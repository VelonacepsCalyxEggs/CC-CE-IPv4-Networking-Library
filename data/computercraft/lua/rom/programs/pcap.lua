-- Capture CEE data packets, optionally filtering and forwarding them.
-- usage: pcap <pin[,pin...]> [--to pin] [--src ip] [--dst ip]
--        [--protocol TCP|UDP|ICMP] [--port n] [--sport n] [--dport n] [--file path]
--   --port n matches packets going to OR coming from port n (like tcpdump);
--   --sport / --dport match only the source / destination port.

-- akin to actual pcap utility

local ip = require("net.ip")
local net_helpers = require("net.helpers")

local args = { ... }
local valueOptions = {
    { flag = "--from",     name = "from",     type = "hardpin", list = true, example = "[1,2,3]" },
    { flag = "--to",       name = "to",       type = "hardpin",              example = "3" },
    { flag = "--src",      name = "src",      type = "ip",                   example = "192.168.1.1" },
    { flag = "--dst",      name = "dst",      type = "ip",                   example = "192.168.1.2" },
    { flag = "--protocol", name = "protocol", type = "string",               example = "TCP" },
    { flag = "--port",     name = "port",     type = "port",                 example = "80" },
    { flag = "--sport",    name = "sport",    type = "port",                 example = "12345" },
    { flag = "--dport",    name = "dport",    type = "port",                 example = "8080" },
    { flag = "--file",     name = "file",     type = "string",               example = "example.txt" },
}

local options = net_helpers.GetOptFromArgsObject(args, valueOptions, "pcap")
---@type table<integer, boolean>
local listenPins = {}
---@diagnostic disable-next-line: param-type-mismatch
for _, pin in ipairs(options.from) do
    listenPins[pin] = true
end
if not next(listenPins) then error("at least one listen pin is required\n" .. net_helpers.CreateUsageFromValueOptions("pcap", valueOptions), 0) end
if options.to then
    if listenPins[options.to] then
        error("passthrough pin must not also be a listen pin", 0)
    end
end

local filterEnabled = options.src or options.dst or options.protocol
    or options.port or options.sport or options.dport

---@param packet ippacket
---@return boolean
local function matches(packet)
    if not filterEnabled then return true end
    if type(packet) ~= "table" then return false end
    local transport = packet.data
    if options.src and packet.src ~= options.src then return false end
    if options.dst and packet.dest ~= options.dst then return false end
    if options.protocol and (type(transport) ~= "table"
        or transport.protocol ~= options.protocol) then
        return false
    end
    local sport = type(transport) == "table" and transport.sport or nil
    local dport = type(transport) == "table" and transport.dport or nil
    if options.port and sport ~= options.port and dport ~= options.port then return false end
    if options.sport and sport ~= options.sport then return false end
    if options.dport and dport ~= options.dport then return false end
    return true
end

local function saveRecord(record)
    local ok, encoded = pcall(textutils.serialiseJSON, record)
    if not ok then
        print("Could not serialize captured packet: " .. tostring(encoded))
        return
    end
    if options.file then
--Types are incorrect or old? There is an append flag...
---@diagnostic disable-next-line: param-type-mismatch
        local file, err = fs.open(options.file, "a")
        if not file then
            print("Could not open capture file: " .. tostring(err))
            return
        end
        file.writeLine(encoded)
        file.close()
    else
        print(encoded)
    end
end
---@type table<integer>
local listenPinList = {}
---@type table<integer, boolean>
local capturePins = {}
for pin in pairs(listenPins) do
    listenPinList[#listenPinList + 1] = pin
    capturePins[pin] = true
end
table.sort(listenPinList)
---@diagnostic disable-next-line: no-unknown
if options.to then capturePins[options.to] = true end
---@type table<integer>
local capturePinList = {}
for pin in pairs(capturePins) do capturePinList[#capturePinList + 1] = pin end
table.sort(capturePinList)
print("Capturing pin(s) " .. table.concat(capturePinList, ", ") ..
    (options.to and ("; bidirectional passthrough via pin " .. options.to) or "") ..
    (options.file and ("; writing " .. options.file) or ""))

while true do
    local event = { os.pullEvent() }
---@diagnostic disable-next-line: no-unknown
    local packet, sender, pin = event[2], event[3], event[4]
    if event[1] == "cee_message" and capturePins[pin] then
---@diagnostic disable-next-line: no-unknown
        ---@cast pin integer
        ---@cast sender integer
        ---@cast packet ippacket
        -- Forward the original payload directly: do not run it through the IP stack.
        if options.to then
            local targets = pin == options.to and listenPinList or { options.to }
            for _, target in ipairs(targets) do
                if target ~= pin then
                    local sent, err = pcall(cee.send, target, packet)
                    if not sent then print("Passthrough failed: " .. tostring(err)) end
                end
            end
        end

        if matches(packet) then
            saveRecord({ time = os.epoch("utc"), pin = pin, sender = sender, packet = packet })
        end
    end
end
