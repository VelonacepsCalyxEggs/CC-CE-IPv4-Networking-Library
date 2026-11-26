-- Honestly will probably be a very useless program.
-- Closed-port example: find which TCP ports a machine is listening on.
-- usage: portscan [target_ip] [first_port] [last_port]
--
-- Each probe is a TCP DATA packet sent from one scanner port to <port> on the target.
--   open   => the target's service ACKs it: an ACK comes back FROM that port
--   closed => the target's stack answers ICMP "destination unreachable", and the
--             error names the port (original_dport)
--   silent => neither (host offline, unroutable, or a service that doesn't ACK)
local host = require("net.host")
local ICMP = require("net.ip").ICMP

local MY_IP = "10.1.1.5"
local args = { ... }
local target = args[1] or "10.2.2.5"
local first = tonumber(args[2]) or 1
local last = tonumber(args[3]) or 100

local stack = host.new({ ip = MY_IP })
local open, closed = {}, {}
---@cast open table<port?, boolean>
---@cast closed table<port?, boolean>
-- One ephemeral port for every probe: the port an ACK comes FROM says which probe it answers.
local scanner = stack:allocPort()
stack:bindTCP(scanner, function(pck, t)
    if pck.src == target and t.packet_type == "ACK" then open[t.sport] = true end
end)

stack:onICMP(function(pck, t)
    local p = t.payload
    -- only count errors reported by the target itself (a router can say "unreachable" too)
    if pck.src == target and p.type == ICMP.DEST_UNREACHABLE
        and p.original_protocol == "TCP" and p.original_sport == scanner then
        closed[p.original_dport] = true
    end
end)

host.run(stack, function()
    print(("Scanning %s ports %d-%d ..."):format(target, first, last))
    for port = first, last do
        stack:sendTCP(target, port, "DATA", port, {}, scanner)
        sleep(0.05)
    end
    sleep(3)

    local nOpen, nClosed, nSilent = 0, 0, 0
    for port = first, last do
        if open[port] then
            nOpen = nOpen + 1
            print("  port " .. port .. " OPEN")
        elseif closed[port] then
            nClosed = nClosed + 1
        else
            nSilent = nSilent + 1
        end
    end
    print(("%d open, %d closed, %d silent"):format(nOpen, nClosed, nSilent))
    if nSilent == last - first + 1 then
        print("Everything was silent: is the target online and routable? Try ping first.")
    end
end)
