---@diagnostic disable: cast-local-type
-- local valueOptions = {
--   ["--from"] = { name = "from", type = "hardpin", list = true, example = "[1,2,3]" },
--   ["--to"] = { name = "to", type = "hardpin", example = "3" },
--   ["--src"] = { name = "src", type = "ip", example = "192.168.1.1" },
--   ["--dst"] = { name = "dst", type = "ip", example = "192.168.1.2" },
--   ["--protocol"] = { name = "protocol", type = "protocol", example = "TCP" },
--   ["--port"] = { name = "port", type = "port", example = "80" },
--   ["--sport"] = { name = "sport", type = "port", example = "12345" },
--   ["--dport"] = { name = "dport", type = "port", example = "8080" },
--   ["--file"] = { name = "file", type = "string", example = "example.txt" }
-- }


---@alias ValueOptionType
---| "hardpin"
---| "number"
---| "ip"
---| "protocol"
---| "port"
---| "string"

---@class ValueOption
---@field name string
---@field type ValueOptionType
---@field list? boolean
---@field example? string|number|number[]

---@alias ValidatedValue string|number|number[]|nil

---@class NetHelpers
net_helpers = {}

-- TODO: Allow for ordered options by how they are structured in the passed valueOptions.

---@param args string[]
---@param valueOptions table<string, ValueOption>
---@param programName string
---@param startIndex? integer
---@return table<string, ValidatedValue>
function net_helpers.GetOptFromArgsObject(args, valueOptions, programName, startIndex)
    if args[1] == "--help" or #args == 0 then
        error(net_helpers.CreateUsageFromValueOptions(programName, valueOptions), 0)
    end
    ---@type table<string, ValidatedValue>
    local options = {}
    local index = startIndex or 1
    while index <= #args do
        local opt = valueOptions[args[index]]
        local value = args[index + 1]
        if not opt or not value then error("invalid option near " .. args[index] .. "\n" .. net_helpers.CreateUsageFromValueOptions(programName, valueOptions), 0) end
        if options[opt.name] then error("option repeated: " .. args[index], 0) end
        local validatedOpt = net_helpers.ValidateOption(opt, value)
        options[opt.name] = validatedOpt
        index = index + 2
    end
    return options
end

---comment
---@param programName string
---@param valueOptions ValueOption[]
---@return string
function net_helpers.CreateUsageFromValueOptions(programName, valueOptions)
    local usage = "Usage: " .. programName .. " [options]\n"
    for _, opt in pairs(valueOptions) do
        usage = usage .. string.format("  --%-10s %s (e.g., %s)\n", opt.name, opt.type, opt.example)
    end
    return usage
end
---@param opt ValueOption
---@param value string
---@return ValidatedValue
function net_helpers.ValidateOption(opt, value)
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

return net_helpers
