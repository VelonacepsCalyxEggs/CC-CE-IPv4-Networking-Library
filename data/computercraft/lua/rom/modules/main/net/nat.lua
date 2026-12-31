-- net/nat.lua
-- Source NAT (SNAT / masquerade) with port rewriting.
--
--   Outbound (LAN -> WAN):  client:port -> remote        =>  public_ip:wan_port -> remote
--   Inbound  (WAN -> LAN):  remote -> public_ip:wan_port =>  remote -> client:port
--
-- A flow table keyed by translated WAN port remembers where to send the reply.
-- ICMP echo uses packet_id as the pseudo-port.
--
-- config:
--   lan = { "pin3", ... }          LAN interfaces (source rewritten outbound)
--   wan = "radio1_4"               WAN interface (destination rewritten inbound)
--   public_ip = "95.31.138.156"    optional; default = WAN interface's address
--   max_flows = 4096
--   timeouts  = { udp = 60, tcp = 600, icmp = 10 }   seconds

local ipmod = require("net.ip")
---@class NatForwardRule
---@field proto "TCP"|"UDP"
---@field public_port port
---@field lan_ip ipaddress
---@field lan_port port

---@class NatTimeouts
---@field udp? number
---@field tcp? number
---@field icmp? number

---@class NatConfig
---@field enabled boolean
---@field lan string[]
---@field wan string
---@field public_ip? ipaddress
---@field timeouts? NatTimeouts
---@field max_flows? integer
---@field forwards? NatForwardRule[]

---@class NatFlow
---@field proto "TCP"|"UDP"|"ICMP"
---@field lanIp ipaddress
---@field lanPort port
---@field wanIp ipaddress
---@field wanPort port
---@field remoteIp ipaddress
---@field remotePort port
---@field origIcmpId? number Present on ICMP flows; the client's original packet_id
---@field expires number Seconds (utc)
---@field outKey string flowsOut key
---@field inKey string flowsIn key
---@field forwarded? boolean true when created from a forwards rule

---@class Nat
---@field stack Stack
---@field wan string
---@field lan table<string, boolean>
---@field publicIp? ipaddress
---@field maxFlows integer
---@field timeouts NatTimeouts
---@field flowsOut table<string, NatFlow>
---@field flowsIn table<string, NatFlow>
---@field usedPorts table<string, boolean> "PROTO|port" reservations (incl. forwards)
---@field nextPort  table<"UDP"|"TCP"|"ICMP", integer>
---@field nextIcmpId integer
---@field forwards table<string, NatForwardRule> keyed "PROTO|public_port"
local Nat = {}
Nat.__index = Nat

local function now()
    if os.epoch then return os.epoch("utc") / 1000 end
    return os.clock()
end

---@param stack Stack
---@param config NatConfig
---@return Nat
function Nat.new(stack, config)
    assert(type(config) == "table", "nat config must be a table")
    assert(type(config.wan) == "string", "nat.wan must be an interface name")
    assert(type(config.lan) == "table" and #config.lan > 0,
        "nat.lan must be a non-empty list of interface names")
    local self = setmetatable({
        stack = stack,
        wan = config.wan,
        lan = {},
        publicIp = config.public_ip,
        maxFlows = config.max_flows or 4096,
        timeouts = config.timeouts or { udp = 60, tcp = 600, icmp = 10 },
        flowsOut = {},
        flowsIn  = {},
        usedPorts = {},
        nextPort = { UDP = 32768, TCP = 32768 },
        nextIcmpId = 1024,
---@diagnostic disable-next-line: param-type-mismatch
    }, Nat)
    for _, name in ipairs(config.lan) do self.lan[name] = true end
    assert(not self.lan[config.wan], "nat.wan must not also be a nat.lan interface")
    self.forwards = {}
    for _, rule in ipairs(config.forwards or {}) do
        assert(type(rule.proto) == "string" and (rule.proto == "TCP" or rule.proto == "UDP"),
            "nat.forwards[*].proto must be TCP or UDP")
        assert(type(rule.public_port) == "number" and rule.public_port >= 1 and rule.public_port <= 65535,
            "nat.forwards[*].public_port must be 1..65535")
        assert(ipmod.parse(rule.lan_ip), "nat.forwards[*].lan_ip must be an address")
        assert(type(rule.lan_port) == "number" and rule.lan_port >= 1 and rule.lan_port <= 65535,
            "nat.forwards[*].lan_port must be 1..65535")
        --- @type string
        local key = rule.proto .. "|" .. rule.public_port
        assert(not self.forwards[key], "duplicate nat.forwards entry: " .. key)
        self.forwards[key] = rule
        -- reserve the public port so outbound SNAT allocation never picks it
        self.usedPorts[rule.proto .. "|" .. rule.public_port] = true
    end
    return self
end

---@param name string
---@return boolean
function Nat:isWanIface(name) return name == self.wan end
---@param name string
---@return boolean
function Nat:isLanIface(name) return self.lan[name] == true end

---@return ipaddress
function Nat:_publicIp()
    if self.publicIp then return self.publicIp end
    local ip = self.stack:getAddress(self.wan)
    if not ip then
        error("NAT: no public_ip configured and WAN interface has no address", 2)
    end
    return ip
end


---@param proto string
---@param lip ipaddress
---@param lport port
---@param rip ipaddress
---@param rport port
---@return string
local function keyOut(proto, lip, lport, rip, rport)
    return proto .. "|" .. lip .. "|" .. tostring(lport) .. "|" .. rip .. "|" .. tostring(rport)
end

---@param proto string
---@param wport port
---@param rip ipaddress
---@param rport port
---@return string
local function keyIn(proto, wport, rip, rport)
    return proto .. "|" .. tostring(wport) .. "|" .. rip .. "|" .. tostring(rport)
end

---@param payload icmppayload
---@return boolean
local function isIcmpErrorForEcho(payload)
    local icmpType = payload.type
    return (icmpType == ipmod.ICMP.DEST_UNREACHABLE
            or icmpType == ipmod.ICMP.TIME_EXCEEDED
            or icmpType == ipmod.ICMP.TABLE_FULL)
        and payload.original_protocol == "ICMP"
        and ipmod.parse(payload.original_dest) ~= nil
        and type(payload.packet_id) == "number"
end

---@param proto "ICMP"|"TCP"|"UDP"
---@return port?
function Nat:_allocateWanPort(proto)
    ---@type integer
    local cursor = self.nextPort[proto] or 32768
    for _ = 1, 16384 do
        cursor = cursor + 1
        if cursor > 65535 then cursor = 32768 end
        if not self.usedPorts[proto .. "|" .. cursor] then
            self.nextPort[proto] = cursor
            return cursor
        end
    end
    return nil
end

---@return port?
function Nat:_allocateIcmpId()
    for _ = 1, 16384 do
        self.nextIcmpId = self.nextIcmpId + 1
        if self.nextIcmpId > 65535 then self.nextIcmpId = 1024 end
        if not self.usedPorts["ICMP|" .. self.nextIcmpId] then
            return self.nextIcmpId
        end
    end
    return nil
end

---@param flow NatFlow
function Nat:_expireFlow(flow)
    if flow.outKey then self.flowsOut[flow.outKey] = nil end
    if flow.inKey  then self.flowsIn[flow.inKey]  = nil end
    if flow.wanPort then self.usedPorts[flow.proto .. "|" .. flow.wanPort] = nil end
end

function Nat:sweep()
    local t = now()
    for _, flow in pairs(self.flowsIn) do
        if flow.expires <= t then self:_expireFlow(flow) end
    end
end

-- Called from Stack:_forward for LAN => WAN traffic. Returns true on success,
-- false when the flow table is full (caller counts nat_no_port and drops).
---@param pck ippacket
---@return boolean
function Nat:translateOut(pck)
    local proto = pck.data.protocol
    if proto ~= "UDP" and proto ~= "TCP" and proto ~= "ICMP" then return true end

    if proto == "ICMP" then
        if pck.data.payload.type ~= ipmod.ICMP.ECHO_REQUEST then return true end
        local id = self:_allocateIcmpId()
        if not id then return false end
        local outKey = keyOut("ICMP", pck.src, 0, pck.dest, 0)
        local inKey  = keyIn("ICMP", id, pck.dest, 0)
        local flow = {
            proto = "ICMP", lanIp = pck.src, lanPort = 0,
            wanIp = self:_publicIp(), wanPort = id,
            remoteIp = pck.dest, remotePort = 0,
            origIcmpId = pck.data.payload.packet_id,
            expires = now() + (self.timeouts.icmp or 10),
            outKey = outKey, inKey = inKey,
        }
        self.flowsOut[outKey] = flow
        self.flowsIn[inKey] = flow
        self.usedPorts["ICMP|" .. id] = true
        pck.src = flow.wanIp
        pck.data.payload.packet_id = id
        return true
    end

    local outKey = keyOut(proto, pck.src, pck.data.sport, pck.dest, pck.data.dport)
    local flow = self.flowsOut[outKey]
    if not flow then
        if #self.flowsIn >= self.maxFlows then return false end
        local wanPort = self:_allocateWanPort(proto)
        if not wanPort then return false end
        local inKey = keyIn(proto, wanPort, pck.dest, pck.data.dport)
        flow = {
            proto = proto, lanIp = pck.src, lanPort = pck.data.sport,
            wanIp = self:_publicIp(), wanPort = wanPort,
            remoteIp = pck.dest, remotePort = pck.data.dport,
            expires = now() + (self.timeouts[proto:lower()] or 60),
            outKey = outKey, inKey = inKey,
        }
        self.flowsOut[outKey] = flow
        self.flowsIn[inKey] = flow
        self.usedPorts[proto .. "|" .. wanPort] = true
    else
        flow.expires = now() + (self.timeouts[proto:lower()] or 60)
    end
    pck.src = flow.wanIp
    pck.data.sport = flow.wanPort
    return true
end

-- Called from Stack:input (via handleReturn) and Stack:_forward for WAN traffic.
-- Only packets addressed to public_ip are translated; everything else passes.
---@param pck ippacket
---@return boolean
function Nat:translateIn(pck)
    if pck.dest ~= self:_publicIp() then return true end
    local proto = pck.data.protocol
    if proto ~= "UDP" and proto ~= "TCP" and proto ~= "ICMP" then return true end

    if proto == "ICMP" then
        local payload = pck.data.payload
        ---@cast payload icmppayload
        ---@type ipaddress
        local remoteIp
        if payload.type == ipmod.ICMP.ECHO_REPLY then
            remoteIp = pck.src
        elseif isIcmpErrorForEcho(payload) then
            remoteIp = payload.original_dest
        else
            return true
        end
        ---@diagnostic disable-next-line: param-type-mismatch
        local key = keyIn("ICMP", payload.packet_id, remoteIp, 0)
        local flow = self.flowsIn[key]
        if not flow then return false end
        flow.expires = now() + (self.timeouts.icmp or 10)
        pck.dest = flow.lanIp
        payload.packet_id = flow.origIcmpId
        return true
    end

    local key = keyIn(proto, pck.data.dport, pck.src, pck.data.sport)
    local flow = self.flowsIn[key]
    if not flow then
        -- A new external client hitting a port-forwarded port, seed the flow.
        local rule = self:_findForward(proto, pck.data.dport)
        if not rule then return false end
        if #self.flowsIn >= self.maxFlows then return false end
        local outKey = keyOut(proto, rule.lan_ip, rule.lan_port, pck.src, pck.data.sport)
        flow = {
            proto = proto, lanIp = rule.lan_ip, lanPort = rule.lan_port,
            wanIp = self:_publicIp(), wanPort = rule.public_port,
            remoteIp = pck.src, remotePort = pck.data.sport,
            expires = now() + (self.timeouts[proto:lower()] or 60),
            outKey = outKey, inKey = key,
            forwarded = true,
        }
        self.flowsOut[outKey] = flow
        self.flowsIn[key]  = flow
    end
    flow.expires = now() + (self.timeouts[proto:lower()] or 60)
    pck.dest = flow.lanIp
    pck.data.dport = flow.lanPort
    return true
end

-- Called from Stack:input for packets addressed to one of our IPs, before delivery.
-- If the packet is a return flow on the WAN interface, translate and forward it.
---@param pck ippacket
---@param iface netinterface
---@return boolean
 function Nat:handleReturn(pck, iface)
    if not self:isWanIface(iface.name) then return false end
    local proto = pck.data.protocol
    if proto ~= "UDP" and proto ~= "TCP" and proto ~= "ICMP" then return false end
    if proto == "ICMP" then
        local payload = pck.data.payload
        ---@cast payload icmppayload
        if payload.type ~= ipmod.ICMP.ECHO_REPLY and not isIcmpErrorForEcho(payload) then
            return false
        end
    end
    local savedDest = pck.dest
    local savedDport = pck.data.dport
    local savedId = proto == "ICMP" and pck.data.payload.packet_id or nil
    if not self:translateIn(pck) then return false end
    local nextHop = self.stack.routes:lookup(pck.dest)
    if not nextHop or not self:isLanIface(nextHop) then
        pck.dest = savedDest
        pck.data.dport = savedDport
        pck.ttl = pck.ttl - 1
        if pck.ttl <= 0 then
            self.stack:_count(iface.name, "ttl_expired")
            return true
        end
        if proto == "ICMP" then pck.data.payload.packet_id = savedId end
        return false
    end
    self.stack:_count(iface.name, "nat_in")
    self.stack:output(nextHop, pck)
    return true
end

---@param proto "TCP"|"UDP"|"ICMP"
---@param publicPort port
---@return NatForwardRule?
function Nat:_findForward(proto, publicPort)
    return self.forwards[proto .. "|" .. publicPort]
end

return Nat
