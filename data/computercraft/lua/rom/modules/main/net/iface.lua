-- An interface hides how bytes physically move. The stack only needs:
--   iface.name
--   iface:send(packet)
--   iface:receive(eventTable) => matched(bool), packet
-- Add new link types (e.g. a different peripheral) by returning the same shape.

local iface = {}

-- cee.send is a main-thread call, from the author's words, it blocks the calling coroutine until the next server tick, and
-- CC discards every event that arrives for that coroutine meanwhile. That is why the stack only
-- calls it from per-interface sender coroutines (see Stack:output). If the mod offers
-- cee.sendAsync (queue for the next tick and return at once), it is used instead.

-- Transmit without letting a hardware error kill the stack, and report the result as
-- true, or false + reason. cee.send / radio.transmit return nothing today, so a nil
-- result counts as success: a busy hub can still drop a packet silently. What this
-- does catch: errors, and an explicit false if the API ever starts returning one.
-- (Stack:stats() shows how much was sent and how bursty it was.)
--- @param fn function
local function transmit(fn, ...)
    local ok, result, reason = pcall(fn, ...)
    if not ok then return false, tostring(result) end
    if result == false then return false, reason and tostring(reason) or "send refused" end
    return true
end

-- Every interface may carry hairpin: false = a packet that arrived here is not
-- forwarded back out of the same interface.

-- Loopback is a virtual interface, sending injects a packet into the owning
-- stack's local receive queue rather than transmitting it to hardware.
---@param name string
---@param enqueue fun(packet: ippacket): boolean, string?
---@return loopbackinterface
function iface.loopback(name, enqueue)
    assert(type(enqueue) == "function", "loopback enqueue callback must be a function")
    return {
        name = name, type = "loopback", hairpin = false,
        send = function(_, packet)
            return enqueue(packet)
        end,
        receive = function()
            return false
        end,
    }
end

-- Wired interface on a CEE hub pin. opts.hairpin = false forbids hairpin forwarding.
---@param name string
---@param hubId integer
---@param pin integer
---@param opts? ifaceoptions
---@return wiredinterface
function iface.wired(name, hubId, pin, opts)
    opts = opts or {}
    return {
        name = name, type = "wired", hub = hubId, pin = pin,
        hairpin = opts.hairpin ~= false,
        send = function(self, packet)
            return transmit(cee.send, { self.hub, self.pin }, packet)
        end,
        receive = function(self, ev)
            if ev[1] ~= "cee_message" then return false end
            if ev[4] == self.pin and ev[5] == self.hub then
                return true, ev[2]
            end
            return false
        end,
    }
end

-- Single pin interface for machines WITHOUT a data hub.
-- One pin carries both rx and tx, usually pin 1.
---@param name string
---@param pin? integer
---@param opts? ifaceoptions
---@return pininterface
function iface.pin(name, pin, opts)
    opts = opts or {}
    return {
        name = name, type = "pin", pin = pin or 1,
        hairpin = opts.hairpin ~= false,
        send = function(self, packet)
            return transmit(cee.send, self.pin, packet)
        end,
        receive = function(self, ev)
            if ev[1] ~= "cee_message" then return false end
            if ev[4] == self.pin and ev[5] == nil then return true, ev[2] end
            return false
        end,
    }
end

-- Radio interface from an already-configured tx/rx radio pair. opts:
--   rxChannel  only messages that arrived on this channel are ours (others are left to
--              other interfaces, or counted as unclaimed by the stack)
--   filter     function(channel, senderId, distance, margin) => true to keep the message;
--              dropped ones are counted (rx_filtered) and never reach the IP layer
--   hairpin    true = forward packets back out of this radio (a repeater). Default
--              false: the medium is shared, so everybody in range already heard the
--              packet, and re-sending it only doubles the load (or starts a loop).
---@param name string
---@param radio any
---@param opts? radiooptions
---@return radiointerface
function iface.radio(name, radio, opts)
    opts = opts or {}
    return {
        name = name, type = "radio", radio = radio,
        channel = opts.channel, filter = opts.filter,
        hairpin = opts.hairpin == true,
        send = function(self, packet)
            return transmit(self.radio.transmit, packet)
        end,
        receive = function(self, ev)
            if ev[1] ~= "cee_radio_message" then return false end
            -- Currently with some assumptions... I pray for a Wiki.
---@diagnostic disable-next-line: no-unknown
            local payload, senderId, channel, distance, margin = ev[2], ev[3], ev[4], ev[5], ev[6]

            if self.channel ~= nil and channel ~= self.channel then return false end
            if self.filter and not self.filter(channel, senderId, distance, margin) then
                return true, nil, "filtered"
            end
            return true, payload
        end,
    }
end

-- Find the tx/rx radios at location, configure them, return a radio interface.
-- location is passed straight to cee.getPeripherals:
--   router (on a hub):  { hubId, pin }
--   client (no hub):    whatever your client's radio is attached to (e.g. a pin number)
-- opts (optional): hairpin, filter (see iface.radio); channel is filled in for you.
---@param name string
---@param location cee.hub.claim_info | integer
---@param channel integer
---@param level integer
---@param opts? radarifaceFromPeripheralOpts
---@return radiointerface?
function iface.radioFromPeripherals(name, location, channel, level, opts)
    opts = opts or {}
    local isHub = type(location) == "table"

    if isHub then
        print("Trying to find radios at " .. tostring(location[1]) .. ", " .. tostring(location[2]) .. "...")
    else
        print("Trying to find radios at " .. tostring(location) .. "...")
    end
    local radio = cee.getModem(location)
    if radio then
        if radio.hasTransmitAntenna() == true then
            radio.setChannel(channel)
            radio.setLevel(level)
        else
            if isHub then
              error("Radio modem must have TX capability; found RX-only at " .. tostring(location[1]) .. ", " .. tostring(location[2]), 0)
            else
              error("Radio modem must have TX capability; found RX-only at " .. tostring(location), 0)
            end
        end
        return iface.radio(name, radio,
            { channel = channel, hairpin = opts.hairpin, filter = opts.filter })
    end
    return nil
end

local function isComputerCraftModem(modem)
    if modem == nil then return false end
    local function hasMethod(name)
---@diagnostic disable-next-line: no-unknown
        local ok, method = pcall(function() return modem[name] end)
        return ok and type(method) == "function"
    end
    return hasMethod("open") and hasMethod("transmit")
end

---@param modem any
---@return boolean
function iface.isComputerCraftModem(modem)
    return isComputerCraftModem(modem)
end

-- A standard ComputerCraft modem interface.
---@param name string
---@param modem any
---@param opts? modemoptions
---@return modeminterface
function iface.modem(name, modem, opts)
    opts = opts or {}
    assert(isComputerCraftModem(modem), "Expected a ComputerCraft modem peripheral")
    local channel = opts.channel or 4242
    local replyChannel = opts.replyChannel or channel
    assert(type(channel) == "number" and channel % 1 == 0 and channel >= 0 and channel <= 65535,
        "ComputerCraft modem channel must be an integer from 0 to 65535")
    assert(type(replyChannel) == "number" and replyChannel % 1 == 0 and replyChannel >= 0 and replyChannel <= 65535,
        "ComputerCraft modem reply channel must be an integer from 0 to 65535")

    local function openIfNeeded(targetChannel)
        if type(modem.isOpen) ~= "function" or not modem.isOpen(targetChannel) then
            modem.open(targetChannel)
        end
    end
    openIfNeeded(channel)
    if replyChannel ~= channel then openIfNeeded(replyChannel) end
    return {
        name = name, type = "modem", modem = modem,
        channel = channel, replyChannel = replyChannel,
        hairpin = opts.hairpin == true,
        send = function(self, packet)
            return transmit(self.modem.transmit, self.channel, self.replyChannel, packet)
        end,
        receive = function(self, ev)
            if ev[1] ~= "modem_message"
                or (ev[3] ~= self.channel and ev[3] ~= self.replyChannel) then return false end
            return true, ev[5]
        end,
    }
end

-- Find a CC modem at a local CEE pin or hub pin.
---@param name string
---@param location integer|integer[]
---@param opts? modemoptions
---@return modeminterface?
function iface.modemFromPeripherals(name, location, opts)
    local modem = cee.getPeripheral(location)
    if not isComputerCraftModem(modem) then return nil end
    return iface.modem(name, modem, opts)
end

return iface
