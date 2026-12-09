---@diagnostic disable: no-unknown
-- Traceroute: show every router between you and a target.
-- usage: traceroute <name|ip> [max_hops] [client_ip|dhcp] [dns_server]
-- (a name is looked up with DNS: from the DHCP lease, or the dns_server argument)
--
-- How it works: send an echo request with TTL 1, then 2, then 3, ...
-- Each router decrements the TTL and, when it reaches 0, drops the packet and
-- answers ICMP "time exceeded" (type 4) from ITS OWN address. The hop where an
-- echo reply (type 0) comes back is the target itself.
local host = require("net.host")
local ip = require("net.ip")
local net_helpers = require("net.helpers")
local ICMP = ip.ICMP

local args = { ... }
local valueOptions = {
    { flag = "--dest",  name = "dest",  type = "string", example = "example.com or 192.168.1.1" },
    { flag = "--src",   name = "src",   type = "ip",     optional = true, example = "192.168.1.2" },
    { flag = "--dns",   name = "dns",   type = "ip",     optional = true, example = "8.8.8.8" },
    { flag = "--hops",  name = "hops",  type = "number", optional = true, example = "16" },
}

local options = net_helpers.GetOptFromArgsObject(args, valueOptions, "traceroute")
local targetName = options.dest
---@cast targetName string
local dnsServer = options.dns
local MAX_HOPS = options.hops or 16
local clientAddress = options.src

local PROBES = 3  -- probes per hop
local TIMEOUT = 2 -- seconds to wait for each probe

local stackOptions = { hostname = "Traceroute" }
if not clientAddress or clientAddress == "dhcp" or clientAddress == "--dhcp" then
    stackOptions.dhcp = true
elseif clientAddress then
    stackOptions.ip = clientAddress
else
    error("invalid client IP: " .. clientAddress)
end
if dnsServer then
    stackOptions.dns = dnsServer
end

local stack = host.new(stackOptions)
local replies = {} -- packet_id => { type, from, at }
local current = 0  -- id of the probe we're waiting for

stack:onICMP(function(pck, t)
    local p = t.payload
    local id = p.packet_id or current
    replies[id] = { type = p.type, from = pck.src, at = os.epoch("local") }
end)

host.run(stack, function()
    local target, resolveError = stack:resolve(targetName)
    if not target then
        print("Cannot resolve " .. targetName .. ": " .. tostring(resolveError))
        return
    end
    print(("traceroute to %s (%s), %d hops max"):format(targetName, target, MAX_HOPS))
    local seq = 0

    for ttl = 1, MAX_HOPS do
        local times, hopAddr = {}, nil
        local reached, unreachable = false, false

        for _ = 1, PROBES do
            seq = seq + 1
            current = seq
            local sentAt = os.epoch("local")
            local ok, err = stack:ping(target, seq, ttl) -- ttl for this probe only
            if not ok then
                print("send failed: " .. tostring(err))
                return
            end

            local deadline = os.clock() + TIMEOUT
            while not replies[seq] and os.clock() < deadline do sleep(0.05) end

            local r = replies[seq]
            if r then
                hopAddr = r.from
                times[#times + 1] = (r.at - sentAt) .. " ms"
                if r.type == ICMP.ECHO_REPLY then reached = true end
                if r.type == ICMP.DEST_UNREACHABLE then unreachable = true end
            else
                times[#times + 1] = "*"
            end
        end

        print(("%2d  %-15s %s"):format(ttl, hopAddr or "*", table.concat(times, "  ")))

        if reached then
            print("Reached " .. target)
            return
        elseif unreachable then
            print("Destination unreachable (reported by " .. tostring(hopAddr) .. ")")
            return
        end
    end
    print("Gave up after " .. MAX_HOPS .. " hops")
end)
