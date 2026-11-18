-- Address helpers, packet building and strict packet validation.
-- validate() returns a *sanitized copy* of the packet containing only known
-- fields, so packets can no longer smuggle in additional fields.

local ip = {}

-- ICMP types
ip.ICMP = {
    ECHO_REPLY       = 0,
    ECHO_REQUEST     = 1,
    DEST_UNREACHABLE = 3,
    TIME_EXCEEDED    = 4,
    TABLE_FULL       = 5,
}

-- Max serialized layer-4 payload
ip.MAX_PAYLOAD_SIZE = 16384

-- Ports: 0..65535. Services bind a well-known port (53, 67, 8123, ...); clients
-- take a free "ephemeral" one from this range (see Stack:allocPort) and servers
-- reply to it. sport 0 means "no reply expected".
ip.EPHEMERAL_FIRST = 49152
ip.EPHEMERAL_LAST = 65535

math.randomseed(os.epoch and os.epoch("utc") or os.time())

-- Wall-clock seconds (used for statistics and lease timing).
function ip.epochSeconds()
    if os.epoch then return os.epoch("utc") / 1000 end
    return os.clock()
end

-- Addresses

-- "10.1.1.1" => 32-bit number, or nil if malformed.
-- decided to semi-enforce the ips to the 0-255 range.
function ip.parse(str)
    if type(str) ~= "string" then return nil end
    local a, b, c, d = str:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return nil end
    local n = 0
    for _, s in ipairs({ a, b, c, d }) do
        if #s > 3 then return nil end
        local v = tonumber(s)
        if v > 255 then return nil end
        n = n * 256 + v
    end
    return n
end

-- 32-bit number => "10.1.1.1"
function ip.tostring(n)
    return string.format("%d.%d.%d.%d",
        math.floor(n / 16777216) % 256,
        math.floor(n / 65536) % 256,
        math.floor(n / 256) % 256,
        n % 256)
end

-- "10.1.1.0/24" => network number, prefix length (or nil)
function ip.parseCIDR(cidr)
    if type(cidr) ~= "string" then return nil end
    local addr, len = cidr:match("^([%d%.]+)/(%d+)$")
    local n = ip.parse(addr)
    len = tonumber(len)
    if not n or len > 32 then return nil end
    return n, len
end

-- Is addr (number) inside net/prefix? arithmetic, no bit library thankfully.
function ip.inSubnet(addr, net, prefix)
    local shift = 2 ^ (32 - prefix)
    return math.floor(addr / shift) == math.floor(net / shift)
end

-- Random locally-administered unicast MAC (seeded, never multicast).
function ip.generateMAC()
    local bytes = {}
    for i = 1, 6 do
        bytes[i] = math.random(0, 255)
    end
    bytes[1] = bytes[1] - bytes[1] % 4 + 2 -- clear multicast bit, set "local" bit
    for i = 1, 6 do
        bytes[i] = string.format("%02X", bytes[i])
    end
    return table.concat(bytes, ":")
end

function ip.validMAC(mac)
    return type(mac) == "string"
        and mac:match("^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$") ~= nil
end

-- Packets

-- Build an IP packet around a layer-4 table. (mac is set by the sender.)
function ip.newPacket(src, dest, transport, ttl)
    return {
        src = src,
        dest = dest,
        protocol = "IP",
        ttl = ttl or 64,
        data = transport,
    }
end

local function isInt(n, lo, hi)
    return type(n) == "number" and n % 1 == 0 and n >= lo and n <= hi
end

local function payloadOk(p)
    local t = type(p)
    if t == "string" then return #p <= ip.MAX_PAYLOAD_SIZE end
    if t == "number" or t == "boolean" then return true end
    if t == "table" then
        if not textutils then return true end
        local ok, s = pcall(textutils.serialise, p)
        return ok and #s <= ip.MAX_PAYLOAD_SIZE
    end
    return false
end

-- Returns a clean layer-4 table, or nil + error.
local function sanitizeTransport(t)
    if t.protocol == "TCP" then
        if t.packet_type ~= "DATA" and t.packet_type ~= "ACK" then
            return nil, "Missing required TCP fields"
        end
        if type(t.packet_id) ~= "number" or not isInt(t.sport, 0, 65535)
            or not isInt(t.dport, 0, 65535) or not payloadOk(t.payload) then
            return nil, "Missing required TCP fields"
        end
        return {
            protocol = "TCP", packet_type = t.packet_type,
            sport = t.sport, dport = t.dport,
            packet_id = t.packet_id, payload = t.payload,
        }
    elseif t.protocol == "UDP" then
        if not isInt(t.sport, 0, 65535) or not isInt(t.dport, 0, 65535)
            or not payloadOk(t.payload) then
            return nil, "Missing required UDP fields"
        end
        return { protocol = "UDP", sport = t.sport, dport = t.dport, payload = t.payload }
    elseif t.protocol == "ICMP" then
        local p = t.payload
        if type(p) ~= "table" or not isInt(p.type, 0, 255) then
            return nil, "Missing required ICMP fields"
        end
        if p.original_dest ~= nil and not ip.parse(p.original_dest) then
            return nil, "Malformed ICMP original_dest"
        end
        if p.packet_id ~= nil and type(p.packet_id) ~= "number" then
            return nil, "Malformed ICMP packet_id"
        end
        -- errors say WHICH flow failed (e.g. which port was closed)
        if p.original_protocol ~= nil and p.original_protocol ~= "TCP"
            and p.original_protocol ~= "UDP" and p.original_protocol ~= "ICMP" then
            return nil, "Malformed ICMP original_protocol"
        end
        if (p.original_sport ~= nil and not isInt(p.original_sport, 0, 65535))
            or (p.original_dport ~= nil and not isInt(p.original_dport, 0, 65535)) then
            return nil, "Malformed ICMP original port"
        end
        return {
            protocol = "ICMP",
            payload = {
                type = p.type, original_dest = p.original_dest, packet_id = p.packet_id,
                original_protocol = p.original_protocol,
                original_sport = p.original_sport, original_dport = p.original_dport,
            },
        }
    end
    return nil, "Unknown layer-4 protocol"
end

-- Validates a packet (duh)
function ip.validate(packet)
    if type(packet) ~= "table" then
        return false, "IP packet is not a table"
    end
    if type(packet.src) ~= "string" or type(packet.dest) ~= "string" then
        return false, "Missing or invalid IP source/destination"
    end
    if not ip.parse(packet.src) or not ip.parse(packet.dest) then
        return false, "Malformed IP address"
    end
    if packet.src == "255.255.255.255" then
        return false, "Broadcast address used as source"
    end
    if packet.dest == "0.0.0.0" then
        return false, "Invalid destination address"
    end
    if packet.protocol ~= "IP" then
        return false, "Unknown network-layer protocol"
    end
    if not isInt(packet.ttl, 0, 255) then
        return false, "Missing or invalid IP TTL"
    end
    if packet.mac ~= nil and not ip.validMAC(packet.mac) then
        return false, "Malformed MAC address"
    end
    if type(packet.data) ~= "table" then
        return false, "Missing layer-4 packet"
    end

    local transport, err = sanitizeTransport(packet.data) -- entering transport layer
    if not transport then
        return false, err
    end

    return true, nil, {
        mac = packet.mac,
        src = packet.src,
        dest = packet.dest,
        protocol = "IP",
        ttl = packet.ttl,
        data = transport,
    }
end

return ip
-- Just a model I keep around, because I live in C#, also I have dimensia.
-- I should probably make an easier way to inspect them for people who hopefully
-- will be using this, like a helper that generates an example packet for each layer.
-- Layer 2 - CEE
-- IP Layer (layer 3)
-- local IPPacket = {
--     mac = "cc:11:11:11:11",
--     src = "1.1.1.1",
--     dest = "2.2.2.2",
--     protocol = "IP",
--     ttl = 64,          -- Time to live
--     data = {} -- where layer 4 lives
-- }
-- Transport Layer (layer 4)
-- local tcpPacket = {
--     protocol = "TCP",
--     packet_type = "DATA", -- Can be "DATA" or "ACK"
--     sport = 51234, -- source port: where the reply goes (a client picks a free ephemeral one)
--     dport = 42,    -- destination port: which service on the destination machine, e.g. DNS, HTTP, etc.
--     packet_id = 1,     -- A random or sequential number
--     payload = {} -- table to hold the actual data eg { "Hello World!" }  or anything more complex
-- }
-- local udpPacket = {
--     src = "1.1.1.1",
--     dest = "2.2.2.2",
--     protocol = "UDP",
--     sport = 51234, -- 0 = "no reply expected"
--     dport = 42,
--     payload = {} -- table to hold the actual data eg { "Hello World!" }  or anything more complex
-- }
-- local icmpPacket = {
--     protocol = "ICMP",
--     payload = {
--         type = 0, -- Type 0 = Echo reply, Type 1 = Echo request, Type 3 = Destination Unreachable, Type 4 = Time Exceeded, Type 5 = Table full (new)
--         original_dest = pck.dest, -- Tells the sender which IP failed
--         original_protocol = "UDP", original_sport = 51234, original_dport = 42 -- ...and which flow (errors only)
--     }
-- }
-- DNS packets are derived from UDP packets.
-- local dnsPacketRequest = {
--     protocol = "UDP",
--     sport = 51234, dport = 53, -- DNS uses port 53; the client's own port is where the answer comes back.
--     payload = {
--         action = "LOOKUP",
--         hostname = "www.funckenobi42.space"
--         reqid = 1234 -- a number to differnciate the response
--     }
-- }
-- local dnsPacketResponse = {
--     protocol = "UDP",
--     sport = 53, dport = 51234, -- the answer swaps the ports
--     payload = {
--         ip = "95.31.138.156", -- Responds with IP (if lookup was done)
--         ttl = 60,             -- seconds the answer may be cached
--         reqid = 1234          -- unknown names answer { error = "NXDOMAIN", reqid = 1234 }
--     }
-- }
-- Reverse lookup (address => name): { action = "REVERSE", ip = "10.1.2.10", reqid = 1 }
--   answers { hostname = "alpha.local", ttl = 60, reqid = 1 }. See net/dns.lua.
-- 5th layer is the payload.
-- local dhcpPacketRequest
