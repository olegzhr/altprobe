local core = require("apisix.core")
local redis = require("resty.redis")
local cjson = require("cjson")

local plugin_name = "redis-logger"

local schema = {
    type = "object",
    properties = {
        output_type = { type = "string", default = "redis", enum = { "redis", "file" } },
        redis_host = { type = "string", default = "127.0.0.1" },
        redis_port = { type = "integer", default = 6379 },
        redis_username = { type = "string", default = "" },
        redis_password = { type = "string", default = "" },
        redis_database = { type = "integer", default = 0 },
        redis_key = { type = "string", default = "log_proxy" },
        -- Multi-mode: logical prefix shared with Altprobe sources.proxy_redis.
        -- Empty keeps the single-list legacy behaviour.
        redis_key_prefix = {
            type = "string", default = "", maxLength = 128,
            pattern = "^[A-Za-z0-9._:-]*$"
        },
        redis_key_scope = {
            type = "string", default = "", maxLength = 128,
            pattern = "^[A-Za-z0-9._-]*$"
        },
        log_file_path = { type = "string", default = "/usr/local/apisix/logs/proxy-json.log" },
        gateway_origin_id = { type = "string", default = "", maxLength = 255 },
        host_name = { type = "string", default = "127.0.0.1" },
        timeout = { type = "integer", default = 1000 },
        max_body_size = { type = "integer", default = 5000 }
    }
}

local _M = {
    version = 1.0,
    priority = 399,
    name = plugin_name,
    schema = schema
}

function _M.check_schema(conf, schema_type)
    if schema_type == core.schema.TYPE_METADATA then
        return true
    end
    local ok, err = core.schema.check(schema, conf)
    if not ok then
        return false, err
    end
    if conf.redis_key_prefix and conf.redis_key_prefix ~= "" and
        (conf.redis_key_prefix:gsub(":+$", "") == "" or not conf.redis_key_scope or
         conf.redis_key_scope == "") then
        return false, "redis_key_prefix requires a prefix and a redis_key_scope"
    end
    return true
end

local function safe_encode(obj)
    local ok, res = pcall(cjson.encode, obj)
    if not ok then
        return nil
    end
    return res
end

-- Redact credentials in header dumps; entity identity never comes from headers.
local function encode_headers(headers)
    local out = {}
    for k, v in pairs(headers or {}) do
        local key = type(k) == "string" and k:lower() or ""
        if key == "authorization" or key == "proxy-authorization"
            or key == "apikey" or key == "cookie" or key == "set-cookie" then
            out[k] = "[REDACTED]"
        else
            out[k] = v
        end
    end
    return safe_encode(out) or "{}"
end

function _M.access(conf, ctx)
    if ctx.ctrlprobe_private_body then
        ctx.request_body = ""
    else
        ngx.req.read_body()
        ctx.request_body = ngx.req.get_body_data() or ""
    end
    ctx.req_headers = encode_headers(core.request.headers(ctx))
    ctx.resp_body = ""

    -- Trace support: Altprobe's proxy.cpp reads a top-level "mcp_method"
    -- field (JSON-RPC method) and matches trace-pattern conditions on it.
    -- Extract it here so altprobe does not have to re-parse the body.
    -- Only decode when the body looks like JSON-RPC and is within a bounded
    -- size, so the access phase never parses arbitrary (large/binary/non-JSON)
    -- request bodies on the hot path.
    ctx.mcp_method = "-"
    local body = ctx.request_body or ""
    local content_type = ngx.var.http_content_type or ""
    local method_parse_limit = 32768
    if #body > 0 and #body <= method_parse_limit
        and content_type:find("application/json", 1, true)
        and body:find('"method"', 1, true) then
        local ok, decoded = pcall(cjson.decode, body)
        if ok and type(decoded) == "table" and type(decoded.method) == "string" then
            ctx.mcp_method = decoded.method
        end
    end
end

function _M.header_filter(conf, ctx)
    ctx.resp_headers = encode_headers(ngx.resp.get_headers())
end

function _M.body_filter(conf, ctx)
    if ctx.ctrlprobe_private_body then return end
    local chunk = ngx.arg[1]
    if chunk then
        local prev = ctx.resp_body or ""
        local max_body_size = conf.max_body_size or 5000
        if #prev < max_body_size then
            ctx.resp_body = prev .. string.sub(chunk, 1, max_body_size - #prev)
        end
    end
end

-- Multi-mode: one list per Consumer under the logical prefix. Events without
-- an authenticated Consumer go to the fallback list owned by one probe.
local function log_key(conf, ctx)
    local prefix = conf.redis_key_prefix
    if not prefix or prefix == "" then
        return conf.redis_key
    end
    -- Tolerate a trailing separator in the configured prefix so
    -- "log_proxy:" and "log_proxy" name the same list family.
    prefix = prefix:gsub(":+$", "")
    if prefix == "" or not conf.redis_key_scope or conf.redis_key_scope == "" then return nil end
    prefix = prefix .. ":" .. conf.redis_key_scope
    local id = ctx.altprobe_consumer_id
    if type(id) == "string" and #id <= 19 and id:match("^[1-9][0-9]*$") then
        return prefix .. ":c" .. id
    end
    return prefix .. ":unassigned"
end

local function send_to_redis(premature, conf, payload, key)
    if premature then
        return
    end

    local red = redis:new()
    red:set_timeout(conf.timeout)

    local authenticated = conf.redis_password and conf.redis_password ~= ""
    local database = conf.redis_database or 0
    local isolated = authenticated or database ~= 0
    local pool = (isolated and "altprobe-isolated:" or "altprobe-default:") ..
        conf.redis_host .. ":" .. conf.redis_port
    local ok, err = red:connect(conf.redis_host, conf.redis_port, {pool = pool})
    if not ok then
        return
    end

    if conf.redis_username and conf.redis_username ~= "" and not authenticated then
        core.log.error("redis-logger: Redis username requires a password")
        red:close()
        return
    end
    if authenticated then
        if conf.redis_username and conf.redis_username ~= "" then
            ok, err = red:auth(conf.redis_username, conf.redis_password)
        else
            ok, err = red:auth(conf.redis_password)
        end
        if not ok then
            core.log.error("redis-logger: Redis authentication failed")
            red:close()
            return
        end
    end

    if database ~= 0 then
        ok, err = red:select(database)
        if not ok then
            core.log.error("redis-logger: Redis database selection failed")
            red:close()
            return
        end
    end

    ok, err = red:rpush(key, payload)
    if not ok then
        core.log.error("redis-logger: Redis queue write failed")
        red:close()
        return
    end
    if isolated then
        red:close()
    else
        red:set_keepalive(10000, 100)
    end
end

local function send_to_file(premature, conf, payload)
    if premature then
        return
    end

    local file, err = io.open(conf.log_file_path, "a")
    if not file then
        core.log.error("redis-logger: log file open failed: ", err)
        return
    end

    local ok, write_err = file:write(payload, "\n")
    file:close()

    if not ok then
        core.log.error("redis-logger: log file write failed: ", write_err)
    end
end

local function publish_log(premature, conf, payload, key)
    if conf.output_type == "file" then
        return send_to_file(premature, conf, payload)
    end

    return send_to_redis(premature, conf, payload, key)
end

function _M.log(conf, ctx)
    -- Identity: gateway-authenticated consumer (auth key) when present, else
    -- observed source IP. mcp_session_id is protocol metadata, not identity.
    local origin = conf.gateway_origin_id
    if not origin or origin == "" then origin = "apisix:" .. ngx.var.hostname .. ":" .. conf.host_name end
    local log_data = {
        gateway_origin_id = origin,
        host_name = conf.host_name,
        consumer_id = ctx.altprobe_consumer_id,
        consumer_name = ctx.altprobe_consumer_name or ctx.consumer_name or "-",
        authenticated_consumer_name = (ctx.consumer and ctx.consumer.username) or ctx.consumer_name or "-",
        agent_key_authenticated = ctx.altprobe_agent_identity ~= nil,
        agent_identity_gateway = ctx.altprobe_agent_identity and ctx.altprobe_agent_identity.gateway or "",
        agent_identity_principal = ctx.altprobe_agent_identity and ctx.altprobe_agent_identity.principal or "",
        presidio = ctx.altprobe_presidio,
        -- Verdict enrichment from the inline verifier. Absent when the route has
        -- no ctrlprobe plugin: a missing decision is "not evaluated", never
        -- "allowed". reason_code is the closed vocabulary; reason keeps detail.
        decision = ctx.altprobe_decision or "",
        reason_code = ctx.altprobe_reason_code or "",
        reason = string.sub(ctx.altprobe_reason or "", 1, 128),
        policy_revision = ctx.altprobe_policy_revision or "",
        mcp_session_id = ngx.var.http_mcp_session_id or "-",
        mcp_method = ctx.mcp_method or "-",
        request_uri = ngx.var.request_uri or "-",
        request_id = ngx.var.request_id or "-",
        request_method = ngx.req.get_method() or "-",
        http_version = ngx.var.server_protocol or "-",
        remote_addr = ngx.var.remote_addr or "-",
        remote_user = ctx.consumer_name or ngx.var.remote_user or "-",
        server_addr = ngx.var.server_addr,
        server_port = tonumber(ngx.var.server_port) or 0,
        time_local = ngx.var.time_local or "-",
        timestamp_ms = math.floor(ngx.req.start_time() * 1000 + 0.5),
        duration = tonumber(ngx.var.request_time) or 0,
        status = ngx.status or 0,
        body_bytes_sent = tonumber(ngx.var.body_bytes_sent) or 0,
        http_referer = ngx.var.http_referer or "-",
        http_host = ngx.var.http_host or "-",
        http_user_agent = ngx.var.http_user_agent or "-",
        http_accept_language = ngx.var.http_accept_language or "-",
        http_accept_encoding = ngx.var.http_accept_encoding or "-",
        http_connection = ngx.var.http_connection or "-",
        http_content_type = ngx.var.http_content_type or "-",
        http_content_length = ngx.var.http_content_length or "-",
        request_body = (ctx.ctrlprobe_private_body or ctx.altprobe_presidio) and "" or (ctx.request_body or ""),
        response_body = (ctx.ctrlprobe_private_body or ctx.altprobe_presidio) and "" or (ctx.resp_body or ""),
        req_headers = ctx.req_headers or "{}",
        resp_headers = ctx.resp_headers or "{}"
    }

    local payload = safe_encode(log_data)
    if not payload then
        return
    end

    local key = log_key(conf, ctx)
    if not key then
        core.log.error("redis-logger: missing namespace for multi-mode")
        return
    end
    local ok, err = ngx.timer.at(0, publish_log, conf, payload, key)
    if not ok then
        core.log.error("redis-logger: async log dispatch failed: ", err)
    end
end

return _M
