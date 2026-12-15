-- netd: the machine's shared network stack
--
--   netd                      status if the daemon runs, otherwise start it
--   netd start [options]      run the daemon in this tab (blocks)
--                             --src <ip|dhcp> --dns <ip> --pin <pin> --hostname <name>
--   netd status               stack overview
--   netd sockets              bound UDP/TCP ports, owner program, traffic, errors
--   netd top                  live sockets view (any key exits)
--   netd stats [reset]        per-interface counters
--   netd unbind <udp|tcp> <port>
--   netd set [<key> <value>]  list or change run-time safe settings
--   netd hosts                local name overrides
--   netd host add <name> <ip> | netd host del <name>
--   netd flush dns            clear the DNS cache
--   netd resolve <name>
--   netd stop                 stop the daemon (releases the DHCP lease)
--
-- Programs started on this computer reuse the daemon's stack through
-- _G.netStack (see host.new / host.run, which honour stack.shared).
--
-- Unbinding a port that a live program still uses makes that program deaf;
-- it is meant for cleaning up after crashed programs.

local host = require("net.host")
local ipmod = require("net.ip")
local net_helpers = require("net.helpers")

local args = { ... }

local function clock() return os.epoch("utc") / 1000 end

local function runningStack()
    local s = _G.netStack
    if s and s.shared then return s end
    return nil
end

local function fmtAge(seconds)
    seconds = math.max(0, math.floor(seconds))
    if seconds < 60 then return seconds .. "s" end
    if seconds < 3600 then return math.floor(seconds / 60) .. "m" end
    if seconds < 86400 then return math.floor(seconds / 3600) .. "h" end
    return math.floor(seconds / 86400) .. "d"
end

local function sortedKeys(t)
    local list = {}
    for k in pairs(t) do list[#list + 1] = k end
    table.sort(list, function(a, b)
        if type(a) == type(b) then return a < b end
        return tostring(a) < tostring(b)
    end)
    return list
end

local function row(key, value)
    print(("%-10s %s"):format(key, tostring(value)))
end

-- Daemon
-- Offtopic, but holy hell, the LuaLS server was a blessing and a curse,
-- I honestly don't have time to type every single table I initialize :/

---@param stack Stack
local function installTracking(stack)
    local Stack = getmetatable(stack).__index
    stack.bindings = { udp = {}, tcp = {} }

    -- Every shell instance has its own program stack, so the daemon's own
    -- `shell` would always answer "netd". Walk up the call stack instead and
    -- use the first frame whose environment carries a different `shell`:
    -- that is the program (or library loaded by it) doing the bind.
    local daemonShell = shell

    local function programName()
        if type(debug.getfenv) ~= "function" then return "?" end
        for level = 1, 24 do
            local ok, env = pcall(function() return debug.getfenv(level) end)
            if not ok then break end -- ran off the top of the stack
            if type(env) == "table" then
                ---@type shell
                local sh = rawget(env, "shell")
                if type(sh) == "table" and sh ~= daemonShell
                    and type(sh.getRunningProgram) == "function" then
                    local okName, name = pcall(sh.getRunningProgram)
                    if okName and name then return name end
                end
            end
        end
        return "?"
    end

    local function wrapBind(kind, method, handlers)
        local orig = Stack[method]
        stack[method] = function(self, port, handler, replace)
            if self[handlers][port] and not replace then
                error(kind:upper() .. " port " .. tostring(port) .. " is already bound", 2)
            end
            local rec = { program = programName(), since = clock(), rx = 0, errors = 0 }
            local function guarded(...)
                rec.rx = rec.rx + 1
                local ok, err = pcall(handler, ...)
                if not ok then
                    rec.errors = rec.errors + 1
                    rec.lastError = tostring(err)
                end
            end
            orig(self, port, guarded, replace)
            self.bindings[kind][port] = rec
        end
    end

    local function wrapUnbind(kind, method)
        local orig = Stack[method]
        stack[method] = function(self, port)
            orig(self, port)
            self.bindings[kind][port] = nil
        end
    end

    wrapBind("udp", "bindUDP", "udpHandlers")
    wrapBind("tcp", "bindTCP", "tcpHandlers")
    wrapUnbind("udp", "unbindUDP")
    wrapUnbind("tcp", "unbindTCP")
end

local function removeTracking(stack)
    stack.bindUDP, stack.bindTCP, stack.unbindUDP, stack.unbindTCP = nil, nil, nil, nil
    stack.bindings = nil
end

local function startDaemon(argv)
    if _G.netStack then
        error("A network stack already exists on this computer", 0)
    end

    local valueOptions = {
        { flag = "--src",      name = "src",      type = "string", optional = true, example = "dhcp or 10.1.1.50" },
        { flag = "--dns",      name = "dns",      type = "string", optional = true, example = "10.1.1.1" },
        { flag = "--pin",      name = "pin",      type = "hardpin", optional = true, example = "1" },
        { flag = "--hostname", name = "hostname", type = "string", optional = true, example = "node1" },
    }
    local options = net_helpers.GetOptFromArgsObject(argv, valueOptions, "netd start")

    local stackOptions = { hostname = options.hostname or "Node", pin = options.pin, log = false }
    local src = options.src
    if not src or src == "dhcp" then
        stackOptions.dhcp = true
    else
        stackOptions.ip = src
    end
    if options.dns then stackOptions.dns = options.dns end

    local stack = host.new(stackOptions)
    stack.log = false
    installTracking(stack)
    stack.netd = { started = clock() }

    print(("netd up: %s (%s)"):format(stack.ip, stack.hostname))
    print("Use 'netd status' from another tab. 'netd stop' or Ctrl+T stops it.")

    local ok, err = pcall(host.run, stack, function()
        -- stack:run() is active now, only from here may programs share it
        stack.shared = true
        _G.netStack = stack
        os.pullEvent("netd_stop")
    end)

    stack.shared = false
    _G.netStack = nil
    removeTracking(stack)
    if not ok and err ~= "Terminated" then error(err, 0) end
    print("netd stopped.")
end

-- Views

---@param stack Stack
local function showStatus(stack)
    row("netd", "running " .. fmtAge(clock() - (stack.netd and stack.netd.started or clock())))
    row("hostname", stack.hostname)
    row("mac", stack.mac)
    row("ip", stack.ip)
    row("dns", stack.dnsServer or "(none)")
    row("forwarding", stack.forwarding and "yes" or "no")
    row("ttl", stack.defaultTTL)
    local ingress = stack.ingressDefault
    for name, mode in pairs(stack.ingressInterfaces or {}) do
        ingress = ingress .. (" %s=%s"):format(name, mode)
    end
    row("ingress", ingress)

    for _, i in ipairs(stack.ifaceList or {}) do
        row("iface", ("%s  addr=%s  hairpin=%s"):format(
            i.name, tostring(stack.addresses[i.name] or "-"), tostring(i.hairpin)))
    end

    if type(stack.dhcpLease) == "table" then
        local parts = {}
        for _, k in ipairs(sortedKeys(stack.dhcpLease)) do
            local v = stack.dhcpLease[k]
            if type(v) == "string" or type(v) == "number" or type(v) == "boolean" then
                parts[#parts + 1] = k .. "=" .. tostring(v)
            end
        end
        row("dhcp lease", table.concat(parts, " "))
    end

    local udp, tcp = 0, 0
    for _ in pairs(stack.udpHandlers) do udp = udp + 1 end
    for _ in pairs(stack.tcpHandlers) do tcp = tcp + 1 end
    row("sockets", ("%d udp, %d tcp"):format(udp, tcp))
end

local function showSockets(stack)
    print(("%-3s %-5s %-17s %4s %6s %3s"):format("PRO", "PORT", "OWNER", "AGE", "RX", "ERR"))
    local found = false
    for _, kind in ipairs({ "udp", "tcp" }) do
        local handlers = kind == "udp" and stack.udpHandlers or stack.tcpHandlers
        for _, port in ipairs(sortedKeys(handlers)) do
            found = true
            local rec = stack.bindings and stack.bindings[kind][port]
            if rec then
                print(("%-3s %-5d %-17s %4s %6d %3d"):format(
                    kind, port, tostring(rec.program):sub(1, 17),
                    fmtAge(clock() - rec.since), rec.rx, rec.errors))
                if rec.lastError then print("    last error: " .. rec.lastError) end
            else
                print(("%-3s %-5d %-17s %4s %6s %3s"):format(kind, port, "(system)", "-", "-", "-"))
            end
        end
    end
    if not found then print("(no sockets bound)") end
end

local function showStats(stack)
    local lines = stack:statsLines()
    if #lines == 0 then print("(no traffic counted yet)") end
    for _, line in ipairs(lines) do print(line) end
    local snapshot = stack:stats()
    print(("counted over %s"):format(fmtAge(snapshot.seconds)))
    if snapshot.hardware then
        local parts = {}
        for _, k in ipairs(sortedKeys(snapshot.hardware)) do
            parts[#parts + 1] = k .. "=" .. tostring(snapshot.hardware[k])
        end
        print("hardware: " .. table.concat(parts, " "))
    end
end

local function top(stack)
    while true do
        term.clear()
        term.setCursorPos(1, 1)
        print(("netd top - %s - any key exits"):format(stack.ip))
        showSockets(stack)
        local timer = os.startTimer(1)
        while true do
            local ev, a = os.pullEvent()
            if ev == "key" or ev == "mouse_click" then
                term.clear()
                term.setCursorPos(1, 1)
                return
            end
            if ev == "timer" and a == timer then break end
        end
    end
end

-- Settings that are (hopefully) safe to change while running
-- The program is so complex now, that it honestly needs a proper test suite
-- But unfortunately hard to setup because of CEE being a dependency.

local function parseOnOff(v)
    if v == "on" or v == "true" or v == "1" then return true end
    if v == "off" or v == "false" or v == "0" then return false end
    return nil
end

local INGRESS = { strict = true, loose = true, off = true }

local SETTINGS = {
    log = {
        help = "on|off (stack log goes to the daemon's tab)",
        get = function(s) return s.log and "on" or "off" end,
        set = function(s, v)
            local b = parseOnOff(v)
            if b == nil then return false, "expected on or off" end
            s.log = b and print or false
            return true
        end,
    },
    hostname = {
        help = "text",
        get = function(s) return s.hostname end,
        set = function(s, v) s.hostname = v return true end,
    },
    ttl = {
        help = "1-255 default TTL for packets we originate",
        get = function(s) return s.defaultTTL end,
        set = function(s, v)
            local n = tonumber(v)
            if not n or n % 1 ~= 0 or n < 1 or n > 255 then return false, "expected 1-255" end
            s.defaultTTL = n
            return true
        end,
    },
    sweep = {
        help = "seconds between neighbour-table sweeps",
        get = function(s) return s.sweepInterval end,
        set = function(s, v)
            local n = tonumber(v)
            if not n or n <= 0 then return false, "expected a positive number" end
            s.sweepInterval = n
            return true
        end,
    },
    dns = {
        help = "server ip or 'none'",
        get = function(s) return s.dnsServer or "(none)" end,
        set = function(s, v)
            if v == "none" then s.dnsServer = nil return true end
            if not ipmod.parse(v) then return false, "not a valid IPv4 address" end
            s.dnsServer = v
            return true
        end,
    },
    txqueue = {
        help = "packets queued per interface and priority",
        get = function(s) return s.txQueueMax end,
        set = function(s, v)
            local n = tonumber(v)
            if not n or n % 1 ~= 0 or n < 1 then return false, "expected a positive integer" end
            s.txQueueMax = n
            return true
        end,
    },
    statsbytes = {
        help = "on|off count tx_bytes (costs CPU)",
        get = function(s) return s.statsBytes and "on" or "off" end,
        set = function(s, v)
            local b = parseOnOff(v)
            if b == nil then return false, "expected on or off" end
            s.statsBytes = b
            return true
        end,
    },
    ["stats-interval"] = {
        help = "seconds between periodic stats lines, 0 = off",
        get = function(s) return s.statsInterval or 0 end,
        set = function(s, v)
            local n = tonumber(v)
            if not n or n < 0 then return false, "expected a number >= 0" end
            s.statsInterval = n
            s.nextStatsAt = ipmod.epochSeconds() + n
            return true
        end,
    },
    ingress = {
        help = "strict|loose|off default source-address filtering",
        get = function(s) return s.ingressDefault end,
        set = function(s, v)
            if not INGRESS[v] then return false, "expected strict, loose or off" end
            s.ingressDefault = v
            s.strictIngress = v == "strict"
            return true
        end,
    },
}

local function cmdSet(stack, key, value)
    if not key then
        for _, k in ipairs(sortedKeys(SETTINGS)) do
            print(("%-15s %-10s %s"):format(k, tostring(SETTINGS[k].get(stack)), SETTINGS[k].help))
        end
        print("ingress.<iface> strict|loose|off|default")
        return
    end

    local ifaceName = key:match("^ingress%.(.+)$")
    if ifaceName then
        if not stack.interfaces[ifaceName] then
            print("Unknown interface " .. ifaceName)
            return
        end
        if not value then
            print(stack.ingressInterfaces[ifaceName] or "default")
        elseif value == "default" then
            stack.ingressInterfaces[ifaceName] = nil
            print("ok")
        elseif INGRESS[value] then
            stack.ingressInterfaces[ifaceName] = value
            print("ok")
        else
            print("expected strict, loose, off or default")
        end
        return
    end

    local setting = SETTINGS[key]
    if not setting then
        print("Unknown setting '" .. key .. "'. Run 'netd set' to list them.")
        return
    end
    if value == nil then
        print(tostring(setting.get(stack)))
        return
    end
    local ok, why = setting.set(stack, value)
    if ok then print(key .. " = " .. tostring(setting.get(stack))) else print(key .. ": " .. tostring(why)) end
end

-- Commands

local function usage()
    print("netd [start|status|sockets|top|stats [reset]|unbind <udp|tcp> <port>|")
    print("     set [key value]|hosts|host add <name> <ip>|host del <name>|")
    print("     flush dns|resolve <name>|stop]")
end

local function need(stack)
    if stack then return stack end
    print("netd is not running. Start it with: netd start")
    return nil
end

local function main()
    local stack = runningStack()
    local cmd = args[1]
    if not cmd then cmd = stack and "status" or "start" end

    if cmd == "start" then
        if stack then print("netd is already running on this computer.") return end
        local rest = {}
        for i = 2, #args do rest[#rest + 1] = args[i] end
        return startDaemon(rest)
    end

    if cmd == "help" or cmd == "--help" or cmd == "-h" then return usage() end

    stack = need(stack)
    if not stack then return end

    if cmd == "status" then
        showStatus(stack)
    elseif cmd == "sockets" or cmd == "ls" then
        showSockets(stack)
    elseif cmd == "top" then
        top(stack)
    elseif cmd == "stats" then
        if args[2] == "reset" then
            stack:resetStats()
            print("counters reset")
        else
            showStats(stack)
        end
    elseif cmd == "unbind" then
        local kind, port = args[2], tonumber(args[3])
        if (kind ~= "udp" and kind ~= "tcp") or not port or port % 1 ~= 0 or port < 0 or port > 65535 then
            print("usage: netd unbind <udp|tcp> <port>")
            return
        end
        local handlers = kind == "udp" and stack.udpHandlers or stack.tcpHandlers
        if not handlers[port] then
            print(kind .. " port " .. port .. " is not bound")
            return
        end
        if kind == "udp" then stack:unbindUDP(port) else stack:unbindTCP(port) end
        print(kind .. " port " .. port .. " unbound")
    elseif cmd == "set" then
        cmdSet(stack, args[2], args[3])
    elseif cmd == "hosts" then
        local names = sortedKeys(stack.hosts)
        if #names == 0 then print("(no local overrides)") end
        for _, name in ipairs(names) do print(("%-20s %s"):format(name, stack.hosts[name])) end
    elseif cmd == "host" then
        local action, name, address = args[2], args[3], args[4]
        if action == "add" and name and address then
            if not ipmod.parse(address) then print("not a valid IPv4 address") return end
            stack.hosts[name] = address
            print(name .. " -> " .. address)
        elseif action == "del" and name then
            if stack.hosts[name] == nil then print("no such host") return end
            stack.hosts[name] = nil
            print("removed " .. name)
        else
            print("usage: netd host add <name> <ip> | netd host del <name>")
        end
    elseif cmd == "flush" then
        if args[2] == "dns" then
            if stack.dnsCache then stack.dnsCache = {} end
            print("DNS cache cleared")
        else
            print("usage: netd flush dns")
        end
    elseif cmd == "resolve" then
        if not args[2] then print("usage: netd resolve <name>") return end
        local address, err = stack:resolve(args[2])
        if address then print(args[2] .. " => " .. address)
        else print("failed: " .. tostring(err)) end
    elseif cmd == "stop" then
        os.queueEvent("netd_stop")
        print("stop requested")
    else
        usage()
    end
end

main()
