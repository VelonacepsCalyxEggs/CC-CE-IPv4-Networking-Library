-- Look up a name (or an address) using the network's DNS server.
-- usage: nslookup <name|ip> [dns_server]
-- With DHCP the DNS server comes from the lease; pass one to override it.
local host = require("net.host")
local dns = require("net.dns")
local ipmod = require("net.ip")

local args = { ... }
local query = args[1] or error("usage: nslookup <name|ip> [dns_server]", 0)

local stack = host.new({ dhcp = true, dns = args[2] })

host.run(stack, function()
    if ipmod.parse(query) then
        local name, err = dns.reverse(stack, query)
        print(name and (query .. " = " .. name) or (query .. ": " .. tostring(err)))
    else
        local address, err = stack:resolve(query)
        print(address and (query .. " = " .. address) or (query .. ": " .. tostring(err)))
    end
end)
