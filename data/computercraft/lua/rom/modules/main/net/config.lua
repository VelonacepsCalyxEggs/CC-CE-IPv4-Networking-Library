---@diagnostic disable: no-unknown
local config = {}
-- There is no god in this function.
local function indentJSON(json)
    local output = {}
    local depth = 0
    local inString = false
    local escaped = false

    local function newline()
        output[#output + 1] = "\n" .. string.rep("  ", depth, "")
    end

    for index = 1, #json do
        local char = json:sub(index, index)
        if inString then
            output[#output + 1] = char
            if escaped then
                escaped = false
            elseif char == "\\" then
                escaped = true
            elseif char == '"' then
                inString = false
            end
        elseif char == '"' then
            inString = true
            output[#output + 1] = char
        elseif char == "{" or char == "[" then
            output[#output + 1] = char
            depth = depth + 1
            local closing = char == "{" and "}" or "]"
            if json:sub(index + 1, index + 1) ~= closing then newline() end
        elseif char == "}" or char == "]" then
            depth = depth - 1
            local opening = char == "}" and "{" or "["
            if json:sub(index - 1, index - 1) ~= opening then
                output[#output + 1] = "\n" .. string.rep("  ", depth, "")
            end
            output[#output + 1] = char
        elseif char == "," then
            output[#output + 1] = char
            newline()
        elseif char == ":" then
            output[#output + 1] = ": "
        else
            output[#output + 1] = char
        end
    end

    return table.concat(output)
end

function config.load(path, defaults)
    if fs.exists(path) then
        local f = fs.open(path, "r")
---@diagnostic disable-next-line: param-type-mismatch
        local data = textutils.unserialiseJSON(f.readAll())
        f.close()
        if type(data) == "table" then
            for k, v in pairs(defaults) do
                if data[k] == nil then data[k] = v end
            end
            return data, true
        end
        -- TODO:
        -- Create a .bak version of the corrupt config, so the user doesn't lose
        -- their config due to a typo... oops.
        --print("Config " .. path .. " is corrupt, using defaults.")
        error("Config " .. path .. " is corrupt or invalid.")
    end
    return defaults, false
end

function config.save(path, data, compact)
    local f, err = fs.open(path, "w")
    if not f then
        print("Could not write config file: " .. err)
        return
    end
    local json = textutils.serialiseJSON(data)
    f.write(compact and json or indentJSON(json))
    f.close()
    return true
end

return config
