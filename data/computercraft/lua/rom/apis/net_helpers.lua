---@diagnostic disable: cast-local-type
local valueOptions = {
    { flag = "--dest",  name = "dest",  type = "string", example = "example.com or 192.168.1.1" },
    { flag = "--src",   name = "src",   type = "ip",     example = "192.168.1.2" },
    { flag = "--dns",   name = "dns",   type = "ip",     example = "8.8.8.8" },
    { flag = "--wait",  name = "wait",  type = "number", example = "2" },
    { flag = "--count", name = "count", type = "number", example = "4" },
}


---@alias ValueOptionType
---| "hardpin"
---| "number"
---| "ip"
---| "protocol"
---| "port"
---| "string"

---@class ValueOption
---@field flag string
---@field name string
---@field type ValueOptionType
---@field list? boolean
---@field example? string|number|number[]
---@field optional? boolean

---@alias ValidatedValue string|number|number[]|nil
---@param args string[]
---@param valueOptions ValueOption[]
---@param programName string
---@param startIndex? integer
---@return table<string, ValidatedValue>
function GetOptFromArgsObject(args, valueOptions, programName, startIndex)
    if args[1] == "--help" then
        error(CreateUsageFromValueOptions(programName, valueOptions), 0)
    end

    ---@type table<string, ValueOption>
    local flagMap = {}
    for _, opt in ipairs(valueOptions) do
        if opt.flag then
            flagMap[opt.flag] = opt
        end
    end

    ---@type table<string, ValidatedValue>
    local options = {}
    local index = startIndex or 1
    local positionalIndex = 1

    while index <= #args do
        local currentArg = args[index]
        local flagOpt = flagMap[currentArg]

        if flagOpt then
            local value = args[index + 1]
            if not value then
                error("invalid option near " .. currentArg .. "\n" .. CreateUsageFromValueOptions(programName, valueOptions), 0)
            end
            if options[flagOpt.name] then
                error("option repeated: " .. currentArg, 0)
            end
            options[flagOpt.name] = ValidateOption(flagOpt, value)
            index = index + 2
        elseif currentArg:sub(1, 2) == "--" then
            error("unknown option: " .. currentArg .. "\n" .. CreateUsageFromValueOptions(programName, valueOptions), 0)
        else
            while valueOptions[positionalIndex] and options[valueOptions[positionalIndex].name] do
                positionalIndex = positionalIndex + 1
            end

            local posOpt = valueOptions[positionalIndex]
            if not posOpt then
                error("unexpected argument near " .. currentArg .. "\n" .. CreateUsageFromValueOptions(programName, valueOptions), 0)
            end

            options[posOpt.name] = ValidateOption(posOpt, currentArg)
            positionalIndex = positionalIndex + 1
            index = index + 1
        end
    end

    return options
end



---@param programName string
---@param valueOptions ValueOption[]
---@return string
function CreateUsageFromValueOptions(programName, valueOptions)
    local usage = "Usage: " .. programName .. " [options]\n"
    for _, opt in pairs(valueOptions) do
        usage = usage .. string.format("  --%-10s %s (e.g., %s)\n", opt.name, opt.type, opt.example)
    end
    return usage
end
---@param opt ValueOption
---@param value string
---@return ValidatedValue
function ValidateOption(opt, value)
  if not opt.name or not opt.type then
    error("invalid value option: " .. textutils.serialize(opt), 0)
  end
  if opt.type == "number" then
    value = tonumber(value)
    if not value or value % 1 ~= 0 then
      error("invalid " .. opt.name .. " value: " .. tostring(value), 0)
    end
  elseif opt.type == "port" then
    value = tonumber(value)
    if not value or value % 1 ~= 0 or value < 1 or value > 65535 then
      error("invalid " .. opt.name .. " port: " .. tostring(value), 0)
    end
  elseif opt.type == "ip" then
    -- Duplicated from net.ip.parse, because CC is weird and doesn't let require net.ip here.
    -- No idea why, but honestly methods like ip.parse should in APIs anyway IMO.
    if type(value) ~= "string" then return nil end
    local a, b, c, d = value:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then n = nil end
    local n = 0
    for _, s in ipairs({ a, b, c, d }) do
        if #s > 3 then n = nil end
        local v = tonumber(s)
        if v > 255 then n = nil end
        n = n * 256 + v
    end
    if not n then
      error("invalid " .. opt.name .. " IP: " .. tostring(value), 0)
    end
  elseif opt.type == "string" then
    if type(value) ~= "string" then
      error("invalid " .. opt.name .. ", value is not a string: " .. tostring(value), 0)
    end
  elseif opt.type == "protocol" then
    value = value:upper()
    if value ~= "TCP" and value ~= "UDP" and value ~= "ICMP" then
      error("invalid " .. opt.name .. " protocol: " .. tostring(value), 0)
    end
  elseif opt.type == "boolean" then
    if value ~= "true" and value ~= "false" then
      error("invalid " .. opt.name .. " boolean: " .. tostring(value), 0)
    end
    value = (value == "true")
  elseif opt.type == "hardpin" then
    if opt.list then
      local pins = {}
      for pin in value:gmatch("%d+") do
        pin = tonumber(pin)
        if not pin or pin % 1 ~= 0 or pin < 1 or pin > cee.getSignalCount() then
          error("invalid " .. opt.name .. " value: " .. tostring(pin), 0)
        end
        table.insert(pins, pin)
      end
      if #pins == 0 then
        error("parsed no valid pins for " .. opt.name, 0)
      end
      return pins
    else
      value = tonumber(value)
      if not value or value % 1 ~= 0 or value < 1 or value > cee.getSignalCount() then
        error("invalid " .. opt.name .. " value: " .. tostring(value), 0)
      end
    end
  else
    error("unknown option type: " .. tostring(opt.type), 0)
  end
---@diagnostic disable-next-line: return-type-mismatch
  return value
end
