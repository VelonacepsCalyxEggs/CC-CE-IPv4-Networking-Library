-- Look up a name (or an address) using the network's DNS server.
-- usage: nslookup <name|ip> [dns_server]
-- With DHCP the DNS server comes from the lease; pass one to override it.
local host = require("net.host")
local dns = require("net.dns")
local ipmod = require("net.ip")
local net_helpers = require("net.helpers")

local args = { ... }
local valueOptions = {
    { flag = "--target",   name = "target",      type = "string",  example = "192.168.1.1 or balls.com" },
    { flag = "--src",      name = "src",      type = "ip",      example = "192.168.1.1",          optional = true },
    { flag = "--file",     name = "file",     type = "string",  example = "/disk/records.json",   optional = true }
}

local options = net_helpers.GetOptFromArgsObject(args, valueOptions, "dnsd")

local target = options.target
---@cast target string

---@diagnostic disable-next-line: assign-type-mismatch
local stack = host.new({ dhcp = options.src == nil, ip = options.src, dns = args[2] })

host.run(stack, function()
    if ipmod.parse(target) then
        local name, err = dns.reverse(stack, target)
        print(name and (target .. " = " .. name) or (target .. ": " .. tostring(err)))
    else
        local address, err = stack:resolve(target)
        print(address and (target .. " = " .. address) or (target .. ": " .. tostring(err)))
    end
end)
