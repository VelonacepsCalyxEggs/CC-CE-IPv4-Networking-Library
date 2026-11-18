-- Names for the network: a resolver for clients and a small server.
--
--   Client (needs the stack running in another coroutine, like tcp.send):
--     local address, err = stack:resolve("alpha.local")   -- "10.1.2.10", or nil + reason
--     local name = require("net.dns").reverse(stack, "10.1.2.10")
--   Which server? opts.server, else stack.dnsServer (host.new({ dns = ... })),
--   else the one the DHCP lease handed out. Literal IPs resolve to themselves,
--   and stack.hosts["name"] = "ip" is a local override that never hits the network.
--
--   Server (the router can run one too: then DHCP clients use it automatically):
--     local srv = require("net.dns").server(stack, {
--         file = "dns_records.json",                 -- optional, loaded and saved here
--         records = { ["router.local"] = "10.1.1.1" }, -- used when there is no file yet
--         ttl = 60,                                   -- how long clients may cache answers
--     })
--     srv:add("alpha.local", "10.1.2.10")   -- saved to the file
--
-- Wire format (UDP, dport 53; the answer goes back to the asker's port):
--   { action = "LOOKUP",  hostname = "alpha.local", reqid = n }  =>  { ip = "...", ttl = 60, reqid = n }
--   { action = "REVERSE", ip = "10.1.2.10",         reqid = n }  =>  { hostname = "...", ttl = 60, reqid = n }
--   an unknown name/address answers { error = "NXDOMAIN", reqid = n }

local ipmod = require("net.ip")

local dns = { PORT = 53 }

local CACHE_MAX = 64
local MAX_TTL = 3600

local function now()
    if os.epoch then return os.epoch("utc") / 1000 end
    return os.clock()
end

-- Lowercase, strip a trailing dot, and check the name: labels of 1..63 letters,
-- digits and hyphens (not starting/ending with one), at most 253 characters.
-- Returns the normalized name, or nil if it isn't a valid name.
function dns.normalize(name)
    if type(name) ~= "string" then return nil end
    name = name:lower()
    if name:sub(-1) == "." then name = name:sub(1, -2) end
    if #name < 1 or #name > 253 then return nil end
    for label in (name .. "."):gmatch("([^.]*)%.") do
        if #label < 1 or #label > 63 or not label:match("^[a-z0-9%-]+$")
            or label:sub(1, 1) == "-" or label:sub(-1) == "-" then
            return nil
        end
    end
    return name
end

-- Client

local function serverFor(stack, opts)
    if opts.server then return opts.server end
    if stack.dnsServer then return stack.dnsServer end
    if stack.dhcpLease and stack.dhcpLease.dns and stack.dhcpLease.dns ~= "0.0.0.0" then
        return stack.dhcpLease.dns
    end
end

-- One request/answer exchange from a throwaway ephemeral port, retried if lost.
local function query(stack, server, request, opts)
    local sock = stack:udp()
    local reqid = math.random(1, 2147483647)
    request.reqid = reqid
    local answer
    sock.handler = function(pck, t)
        local p = t.payload
        if pck.src == server and t.sport == dns.PORT and type(p) == "table" and p.reqid == reqid then
            answer = p
            os.queueEvent("dns_reply") -- wake-up only
        end
    end

    local attempts, timeout = opts.attempts or 3, opts.timeout or 2
    for _ = 1, attempts do
        local sent, err = sock:send(server, dns.PORT, request)
        if not sent then
            sock:close()
            return nil, err
        end
        local timer = os.startTimer(timeout)
        while not answer do
            local event, id = os.pullEvent()
            if event == "timer" and id == timer then break end
        end
        os.cancelTimer(timer)
        if answer then break end
    end
    sock:close()
    return answer
end

local function ttlOf(answer)
    local ttl = type(answer.ttl) == "number" and answer.ttl or 0
    return math.max(0, math.min(MAX_TTL, ttl))
end

-- Name => address. Returns the address, or nil + reason
-- ("invalid name", "NXDOMAIN", "timeout", "no DNS server configured", ...).
-- opts: server, attempts (3), timeout seconds per attempt (2)
function dns.resolve(stack, name, opts)
    opts = opts or {}
    if type(name) ~= "string" then return nil, "invalid name" end
    if ipmod.parse(name) then return name end
    local host = dns.normalize(name)
    if not host then return nil, "invalid name" end

    if stack.hosts and stack.hosts[host] then return stack.hosts[host] end

    stack.dnsCache = stack.dnsCache or {}
    local cached = stack.dnsCache[host]
    if cached and cached.expires > now() then return cached.ip end

    local server = serverFor(stack, opts)
    if not server then return nil, "no DNS server configured" end

    local answer, err = query(stack, server, { action = "LOOKUP", hostname = host }, opts)
    if not answer then return nil, err or "timeout" end
    if answer.error then return nil, tostring(answer.error) end
    if not ipmod.parse(answer.ip) then return nil, "bad answer" end

    local ttl = ttlOf(answer)
    if ttl > 0 then
        local count = 0
        for _ in pairs(stack.dnsCache) do count = count + 1 end
        if count >= CACHE_MAX then stack.dnsCache = {} end
        stack.dnsCache[host] = { ip = answer.ip, expires = now() + ttl }
    end
    return answer.ip
end

-- Address => name (not cached). Returns the name, or nil + reason.
function dns.reverse(stack, address, opts)
    opts = opts or {}
    if not ipmod.parse(address) then return nil, "invalid address" end
    local server = serverFor(stack, opts)
    if not server then return nil, "no DNS server configured" end
    local answer, err = query(stack, server, { action = "REVERSE", ip = address }, opts)
    if not answer then return nil, err or "timeout" end
    if answer.error then return nil, tostring(answer.error) end
    if not dns.normalize(answer.hostname) then return nil, "bad answer" end
    return answer.hostname
end

--------------------------------------------------
-- Server
--------------------------------------------------

local Server = {}
Server.__index = Server

-- Add or change a record. Returns true, or false + reason. Saved if a file is set.
function Server:add(name, address)
    local host = dns.normalize(name)
    if not host then return false, "invalid name" end
    if not ipmod.parse(address) then return false, "invalid address" end
    self.records[host] = address
    self:save()
    return true
end

function Server:remove(name)
    local host = dns.normalize(name)
    if not host or not self.records[host] then return false end
    self.records[host] = nil
    self:save()
    return true
end

-- The name for an address (the alphabetically first one if several share it).
function Server:nameOf(address)
    local best
    for name, recordAddress in pairs(self.records) do
        if recordAddress == address and (not best or name < best) then best = name end
    end
    return best
end

function Server:save()
    if not self.file then return end
    require("net.config").save(self.file, { records = self.records })
end

-- Start answering on port 53 of stack. opts: file, records, ttl.
function dns.server(stack, opts)
    opts = opts or {}
    local self = setmetatable({
        stack = stack, records = {}, file = opts.file,
        ttl = opts.ttl or 60, queries = 0,
    }, Server)
    assert(type(self.ttl) == "number" and self.ttl >= 0 and self.ttl <= MAX_TTL,
        "dns ttl must be 0.." .. MAX_TTL)

    -- a records file that exists is authoritative; opts.records only seeds a new one
    local initial = opts.records or {}
    if self.file then
        local data = require("net.config").load(self.file, { records = initial })
        initial = type(data.records) == "table" and data.records or {}
    end
    for name, address in pairs(initial) do
        local host = dns.normalize(name)
        if host and ipmod.parse(address) then
            self.records[host] = address
        else
            print("DNS: skipping invalid record " .. tostring(name) .. " = " .. tostring(address))
        end
    end

    self.socket = stack:udp(dns.PORT, function(packet, transport)
        local request = transport.payload
        if type(request) ~= "table" or type(request.reqid) ~= "number" then return end
        local reply
        if request.action == "LOOKUP" then
            local host = dns.normalize(request.hostname)
            local address = host and self.records[host]
            reply = address and { ip = address, ttl = self.ttl } or { error = "NXDOMAIN" }
        elseif request.action == "REVERSE" then
            local name = ipmod.parse(request.ip) and self:nameOf(request.ip)
            reply = name and { hostname = name, ttl = self.ttl } or { error = "NXDOMAIN" }
        else
            return
        end
        self.queries = self.queries + 1
        reply.reqid = request.reqid
        self.socket:reply(packet, reply)
    end)
    return self
end

return dns
