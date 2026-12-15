-- One-call setup for client machines (no data hub: one pin and/or a radio),
-- so programs don't repeat the interface boilerplate.
--
--   local host = require("net.host")
--   local stack = host.new({ ip = "10.1.1.5" })
--   stack:bindUDP(5000, function(pck, transport, s) ... end)
--   host.run(stack, function() ... your own code ... end)

local iface = require("net.iface")
local Stack = require("net.stack")

---@class HostRadioOptions
---@field location any
---@field channel? integer
---@field rf? any
---@field hairpin? boolean
---@field filter? radiofilter

---@class HostModemOptions
---@field location? integer|integer[]|cee.hub.claim_info
---@field channel? integer
---@field replyChannel? integer
---@field hairpin? boolean

---@class HostOptions
---@field ip? ipaddress
---@field dhcp? boolean|{timeout?: number}
---@field dns? ipaddress
---@field pin? integer|false
---@field radio? HostRadioOptions
---@field modem? HostModemOptions
---@field hostname? string
---@field verbose? boolean
---@field addresses? table<string, ipaddress>
local host = {}

-- opts:
--   ip        static address; must be inside the subnet the router routes to
--             the cable you plugged in (omit when using DHCP; wins over dhcp)
--   dhcp      true or { timeout=seconds } to request an address from a DHCP server
--   dns       address of a DNS server for stack:resolve (with DHCP the lease's
--             server is used when this is omitted)
--   pin       pin number, default 1; false = no wired interface
--   radio     optional { location=, tx_channel=, rx_channel=, rf= }
--   modem     optional { location=, channel=, replyChannel= }; defaults to pin 1/channel 4242
--   hostname  optional
--   verbose   true = print every packet the stack handles
---@param opts HostOptions
---@return Stack
function host.new(opts)
    if _G.netStack then return _G.netStack end

    local wantsDHCP = type(opts) == "table"
        and (opts.dhcp == true or type(opts.dhcp) == "table")
    assert(type(opts) == "table" and (opts.ip or wantsDHCP),
        "host.new needs opts.ip or opts.dhcp")
    if opts.ip and wantsDHCP then
        print("host.new: opts.ip is set, ignoring opts.dhcp (a static address wins).")
        wantsDHCP = false
    end
    local stack = Stack.new({
        ip = opts.ip or "0.0.0.0",
        hostname = opts.hostname or "Client",
        dns = opts.dns,
        forwarding = false,
        strictIngress = false,
---@diagnostic disable-next-line: assign-type-mismatch
        log = opts.verbose and print or false,
    })
    if opts.modem then
        local location = opts.modem.location
        if location == nil then
            assert(opts.pin ~= false, "host.new: modem.location is required when pin=false")
            location = opts.pin or 1
        end
---@diagnostic disable-next-line: param-type-mismatch
        local modem = iface.modemFromPeripherals("uplink", location, opts.modem)
        if not modem then
            error("host.new: no ComputerCraft modem found at " .. tostring(location), 0)
        end
        stack:addInterface(modem)
    elseif opts.pin ~= false then
        local peripheralOnPin = cee.getPeripheral(opts.pin or 1)
        if iface.isComputerCraftModem(peripheralOnPin) then
            stack:addInterface(iface.modem("uplink", peripheralOnPin))
        elseif peripheralOnPin and type(peripheralOnPin.hasReceiveAntenna) == "function" and type(peripheralOnPin.hasTransmitAntenna) == "function" then
            local ok, a = pcall(peripheralOnPin.hasReceiveAntenna)
            local ok2, b = pcall(peripheralOnPin.hasTransmitAntenna)
            if ok and a == true and ok2 and b == true then
                if opts.radio then
                  local radio = iface.radioFromPeripherals(
                      "radio", opts.pin or 1, opts.radio.channel, opts.radio.rf)
                  if radio then stack:addInterface(radio) else print("No radio found, continuing without it.") end
                else
                  print("Uplink is connected to a radio peripheral, but no radio opts were passed, setting frequency to 433 and Gain to 32.")
                  local radio = iface.radioFromPeripherals("radio", opts.pin or 1, 433, 32)
                  if radio then stack:addInterface(radio) else print("No radio found, continuing without it.") end
                end
            end
        else
            stack:addInterface(iface.pin("uplink", opts.pin or 1))
        end
    end
    if #stack.ifaceList == 0 then
        error("No usable interface: set opts.pin and/or attach a radio or modem.")
    end
    stack.routes:add("0.0.0.0/0", stack.interfaces["uplink"] and "uplink" or "radio")
    if wantsDHCP then
        local ok, err = pcall(require("net.dhcp").acquire, stack,
            type(opts.dhcp) == "table" and opts.dhcp or nil)
        if not ok then
            error("Could not get an address via DHCP (" .. tostring(err)
                .. "). Is the cable connected and DHCP enabled on the router?", 0)
        end
        print("DHCP: got address " .. stack.ip)
    end
    return stack
end

-- Run the stack next to your own functions. Returns when ANY of them ends.
-- A DHCP lease is handed back on the way out (normal end or Ctrl+T).
---@param stack Stack
---@param ... fun()
function host.run(stack, ...)
    local userFns = { ... }

    if stack.shared then
        if #userFns == 1 then
            return userFns[1]()
        end
        return parallel.waitForAny(unpack(userFns))
    end

    local fns = { function() stack:run() end, ... }
    local ok, err = pcall(parallel.waitForAny, unpack(fns))

    stack.txActive, stack.txIdle = {}, {}
    if stack.dhcpClient then
        pcall(require("net.dhcp").release, stack)
    end
    if not ok then error(err, 0) end
end

return host
