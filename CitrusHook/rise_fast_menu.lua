-- rise_fast_menu.lua  (Rise Fast Save & Load 1.4)
-- 1) Shows the state of the rise_fast.dll plugin (fast saving and loading) in the game's options menu
--    (needs "Custom In-Game Mod Menu API") and in the REFramework window (Insert key).
--    It reads reframework/data/rise_fast_status.json, written by the plugin.
-- 2) Removes the 1 s minimum wait after saving: isNowSaving() stays true while the "Saving" icon
--    (snow.gui.GuiNowSaving) is shown, at least 1 s even if the file is already written. It only returns
--    false once everything is really done: service idle, nothing queued, native write finished and, with
--    the plugin, the file already checked on disk. To keep the original wait, add a line "keep_save_wait"
--    to reframework/data/rise_fast.txt.
-- 3) If the plugin reports that a saved file failed its check, it asks the game to save again (with the
--    game's own encryption, since the plugin turns itself off).
-- 4) On / Off switch in the menu (title screen only), to compare with the original game without leaving
--    it. Writes the first line of rise_fast.txt ("replace load" or "shadow"); the plugin re-reads it at
--    the start of every load and save.
-- 5) Stopwatch (under "Show details"): every load (from picking the character to being able to move) and
--    every save (while the game says it is saving), per mode. Stored in rise_fast_times.json.

local STATUS_FILE = "rise_fast_status.json"

-- ---------------------------------------------------------------- no minimum wait after saving
local cutWait = true
do
    local ok, cfg = pcall(fs.read, "rise_fast.txt")
    if ok and type(cfg) == "string" then
        for line in cfg:gmatch("[^\r\n]+") do
            if line:match("^%s*espera_minima") or line:match("^%s*keep_save_wait") then cutWait = false end
        end
    end
end
-- ---------------------------------------------------------------- mode on / off
local function readCfg()
    local ok, c = pcall(fs.read, "rise_fast.txt")
    c = (ok and type(c) == "string") and c or ""
    if c:sub(1, 3) == "\239\187\191" then c = c:sub(4) end      -- UTF-8 BOM (the plugin skips it too)
    return c
end
-- First line read exactly like the plugin does: spaces/tabs, then "replace" (on) or anything else (off)
local function cfgModeOn() return (readCfg():match("^[^\r\n]*") or ""):match("^[ \t]*replace") ~= nil end
local modeActive = cfgModeOn()
local function setMode(on)
    local c = readCfg()
    local first = c:match("^[^\r\n]*") or ""
    local rest = c
    if first:match("^[ \t]*replace") or first:match("^[ \t]*shadow") then
        rest = c:match("^[^\r\n]*\r?\n(.*)$") or ""          -- replace only a mode line
    end                                                       -- otherwise (steamid=, folder=...) keep it below
    pcall(fs.write, "rise_fast.txt", (on and "replace load" or "shadow") .. "\n" .. rest)
    modeActive = cfgModeOn()
    log.info("[rise_fast] mode " .. (modeActive and "on" or "off"))
    return modeActive == on
end

local modeNote = nil      -- switch notice in the menu
local waitsCut, cutting = 0, false
local svc_td = sdk.find_type_definition("snow.SnowSaveService")
local nat_td = sdk.find_type_definition("via.storage.saveService.SaveService")
local m_isNowSaving = svc_td and svc_td:get_method("isNowSaving")
local m_isIdle = svc_td and svc_td:get_method("isIdle")
local m_natState = nat_td and nat_td:get_method("get_SaveState")
local m_natResult = nat_td and nat_td:get_method("get_LastSaveResult")
local cutInstalled = false

-- The game is no longer saving anything (service idle, empty queue, native write finished)
local function gameIdle()
    local s = sdk.get_managed_singleton("snow.SnowSaveService")
    if not s then return false end
    local ok, done = pcall(function()
        if not m_isIdle:call(s) then return false end
        if s:get_field("_SnowSaveState") ~= 0 then return false end
        local q = s:get_field("_ReserveQueue")
        if q == nil or q:call("get_Count") ~= 0 then return false end
        if m_natState:call(nil) ~= 1 then return false end       -- 1 = idle
        if m_natResult:call(nil) == 1 then return false end      -- 1 = in progress
        return true
    end)
    return ok and done == true
end

-- Which screen the game is on: 0 title, 1 village, 2 quest (snow.SnowGameManager.StatusType)
local function gameStatus()
    local gm = sdk.get_managed_singleton("snow.SnowGameManager")
    if not gm then return nil end
    local ok, st = pcall(function() return gm:call("getStatus") end)
    return ok and st or nil
end

-- Re-save after a failed check. resaveSeen starts at the plugin's current count, so a script reset
-- (or a status file left over from an earlier session) does not ask for the same re-save twice.
local resaveSeen = 0
do
    local ok, s = pcall(json.load_file, "rise_fast_status.json")
    if ok and type(s) == "table" then resaveSeen = tonumber(s.volver_a_guardar or 0) or 0 end
end
local resaveQueue = {}

-- The plugin has checked everything saved on disk ("por_comprobar" = 0). Without the plugin there is nothing to wait for.
-- (the plugin writes its status when the game starts, before scripts are loaded)
local pluginPresent
do local ok, s = pcall(json.load_file, "rise_fast_status.json"); pluginPresent = ok and type(s) == "table" end
local lastPendRead, lastPendOk = -1, false
local function pluginChecked()
    if not pluginPresent then return true end
    local now = os.clock()
    if now - lastPendRead < 0.05 then return lastPendOk end
    lastPendRead = now
    local ok, s = pcall(json.load_file, "rise_fast_status.json")
    if not ok or type(s) ~= "table" then lastPendOk = false; return false end   -- unreadable: keep waiting
    lastPendOk = tonumber(s.por_comprobar or -1) == 0
        and s.estado ~= "desactivado"                              -- a check failed this session: keep the game's wait
        and (tonumber(s.volver_a_guardar or 0) or 0) <= resaveSeen   -- a new failure not yet handled
        and #resaveQueue == 0                                      -- a re-save still to be made
    return lastPendOk
end

-- Only once the save has really finished and the file was checked: what is left is the "Saving" icon (1 s minimum)
local function reallyDone()
    return gameIdle() and pluginChecked()
end

if cutWait and m_isNowSaving and m_isIdle and m_natState and m_natResult then
    sdk.hook(m_isNowSaving, function(args) end, function(retval)
        if modeActive and (sdk.to_int64(retval) & 1) == 1 and reallyDone() then
            if not cutting then waitsCut = waitsCut + 1; cutting = true end   -- once per save
            return sdk.to_ptr(0)
        end
        cutting = false
        return retval
    end)
    cutInstalled = true
end
local function waitText()
    if not cutWait or not modeActive then return "Original (1 s minimum)" end
    if not cutInstalled then return "Could not install" end
    return "Removed"
end
local status = nil
local lastRead = -100

-- ---------------------------------------------------------------- save again if a check fails
-- If the plugin checks a freshly saved file and it does not pass, the plugin turns itself off and reports it
-- ("volver_a_guardar" goes up). Then the game is asked to save again, with its own encryption.
local m_saveChara = svc_td and svc_td:get_method("saveCharaData")
local m_saveSystem = svc_td and svc_td:get_method("saveSystemData")
local m_doUpdate = svc_td and svc_td:get_method("doUpdate")
local resaveDone, resaveLastT = 0, -100
local resaveMsg = nil
if m_doUpdate and m_saveChara and m_saveSystem then
    sdk.hook(m_doUpdate, function(args) end, function(retval)
        if #resaveQueue > 0 and os.clock() - resaveLastT > 2 and gameStatus() == 1 and gameIdle() then
            local what = table.remove(resaveQueue, 1)
            resaveLastT = os.clock()
            local ok, err = pcall(function()
                local s = sdk.get_managed_singleton("snow.SnowSaveService")
                if what == "chara" then s:call("requestSaveChara") else m_saveSystem:call(s) end   -- character: through the game's queue
            end)
            resaveDone = resaveDone + 1
            resaveMsg = (what == "chara" and "Character" or "System") .. (ok and " data saved again with the game's encryption" or (" data: could not request a new save (" .. tostring(err) .. "); please save manually"))
            log.info("[rise_fast] " .. resaveMsg)
        end
        return retval
    end)
end

local function refresh()
    local now = os.clock()
    if now - lastRead < 1.0 then return end
    lastRead = now
    local ok, s = pcall(json.load_file, STATUS_FILE)
    if ok and type(s) == "table" then status = s end
    local n = status and tonumber(status.volver_a_guardar or 0) or 0
    if n > resaveSeen then
        resaveSeen = n
        local f = tostring(status.archivo_fallido or "")
        if f:match("^data00%-1") then table.insert(resaveQueue, "system")
        elseif f:match("Slot") then table.insert(resaveQueue, "chara")
        else table.insert(resaveQueue, "chara"); table.insert(resaveQueue, "system") end
        resaveMsg = "Check failed for " .. (f ~= "" and f or "the save") .. ": the game will save again as soon as you are in the village"
        log.info("[rise_fast] " .. resaveMsg)
    end
end
re.on_frame(refresh)

-- ---------------------------------------------------------------- stopwatch
local TIMES_FILE = "rise_fast_times.json"
local times = nil
do
    local okr, raw = pcall(fs.read, TIMES_FILE)
    if okr and type(raw) == "string" and raw:match("%S") then
        local ok, t = pcall(json.load_file, TIMES_FILE); if ok and type(t) == "table" then times = t end
    end
end
local function fixTimes()
    times = type(times) == "table" and times or {}
    for _, m in ipairs({ "on", "off" }) do
        times[m] = type(times[m]) == "table" and times[m] or {}
        for _, k in ipairs({ "load", "save" }) do times[m][k] = type(times[m][k]) == "table" and times[m][k] or {} end
    end
end
fixTimes()
local lastLoad, lastSave = nil, nil
local function record(kind, secs, on)
    local t = times[on and "on" or "off"][kind]
    table.insert(t, math.floor(secs * 1000 + 0.5) / 1000)
    while #t > 30 do table.remove(t, 1) end
    pcall(json.dump_file, TIMES_FILE, times)
    local txt = string.format("%.2f s (%s)", secs, on and "on" or "off")
    if kind == "load" then lastLoad = txt; modeNote = nil else lastSave = txt end
    log.info(string.format("[rise_fast] %s: %.3f s, mod %s", kind, secs, on and "on" or "off"))
end
local function avgText(on, kind)
    local t = times[on and "on" or "off"][kind]
    if #t == 0 then return "-" end
    local s = 0; for _, v in ipairs(t) do s = s + v end
    return string.format("%.2f s (%d)", s / #t, #t)
end
local function resetTimes() times = nil; fixTimes(); pcall(json.dump_file, TIMES_FILE, times); lastLoad, lastSave = nil, nil end

local loadT0, loadMode, saveT0, saveMode = nil, nil, nil, nil
local function atTitle() return gameStatus() == 0 and loadT0 == nil end

local m_reqLoadChara = svc_td and svc_td:get_method("requestLoadChara")
if m_reqLoadChara then
    sdk.hook(m_reqLoadChara, function(args)
        if gameStatus() == 0 then loadT0 = os.clock(); loadMode = modeActive end   -- character picked on the title screen
    end, function(r) return r end)
end
re.on_frame(function()
    local st = gameStatus()
    if loadT0 then
        local el = os.clock() - loadT0
        if el > 180 then loadT0 = nil
        elseif el > 0.5 and st ~= nil and st >= 1 then
            local nl = sdk.get_managed_singleton("snow.NowLoading")
            local fm = sdk.get_managed_singleton("snow.FadeManager")
            local ok, done = pcall(function()
                return not nl:call("get_isBusy") and not fm:call("get_isBusy") and fm:call("get_FadeAlpha") == 0
            end)
            if ok and done then record("load", el, loadMode); loadT0 = nil end   -- loading screen closed and fade finished
        end
    end
    if st ~= nil and st >= 1 and m_isNowSaving then
        local s = sdk.get_managed_singleton("snow.SnowSaveService")
        local ok, v = pcall(function() return m_isNowSaving:call(s) end)   -- what the game sees (with or without the wait removed)
        if ok then
            if v and not saveT0 then saveT0 = os.clock(); saveMode = modeActive
            elseif not v and saveT0 then record("save", os.clock() - saveT0, saveMode); saveT0 = nil end
        end
    else saveT0 = nil end
end)

local STATE_TEXT = {
    activo       = "Active",
    esperando    = "Active (getting ready)",
    sin_comprobador = "Active (saving at normal speed)",
    desactivado  = "Off (safety fallback)",
    apagado      = "Off",
    no_instalado = "Not working",
}
local STATE_TIP = {
    activo       = "Saving and loading are faster.",
    esperando    = "The plugin turns on after its first check of your save files.",
    sin_comprobador = "Saves can't be checked, so they use the game's code.",
    desactivado  = "Something did not check out, so the game is using its own code again. Your saves are safe.",
    apagado      = "Turned off by you: the game uses its original code.",
    no_instalado = "The plugin could not be installed. The game uses its original code.",
}

local function stateText()
    if not status then return "Not installed" end
    return STATE_TEXT[status.estado] or tostring(status.estado)
end

local function num(v) return v and tostring(math.floor(v)) or "-" end

-- ---------------------------------------------------------------- in-game menu (ModOptionsMenu)
local function moduleAvailable(name)
    if package.loaded[name] then return true end
    for _, searcher in ipairs(package.searchers or package.loaders) do
        local loader = searcher(name)
        if type(loader) == "function" then
            package.preload[name] = loader
            return true
        end
    end
    return false
end

local modUI = nil
-- (fixed tables: the API compares these lists by identity; a new table every frame rebuilds the menu nonstop)
local TOGGLE_NAMES = { "Off", "On" }
local TOGGLE_MSGS = { "Original game code.", "Fast saving and loading." }
local DETAIL_NAMES = { "Hide", "Show" }
local DETAIL_MSGS = { "Hide the details.", "Show the details." }
local showDetails = false
if moduleAvailable("ModOptionsMenu.ModMenuApi") then
    local ok, api = pcall(require, "ModOptionsMenu.ModMenuApi")
    if ok then modUI = api end
end

local TOGGLE_TIP = "Off: the game saves and loads with its original code.\nCan only be changed on the title screen."

if modUI then
    modUI.OnMenu("Rise Fast Save & Load", "Faster saving and loading.", function()
        refresh()
        if not status then
            modUI.Label("Status", stateText(), "rise_fast.dll is not running.\nIt must be in reframework/plugins.")
            return
        end
        local _, on = modUI.Toggle("Rise Fast Save & Load", modeActive, TOGGLE_TIP, TOGGLE_NAMES, TOGGLE_MSGS, true)
        if on ~= modeActive then   -- (compare the value: the API's "changed" flag is lost when the menu is rebuilt)
            if atTitle() then setMode(on); modeNote = on and "On from the next load" or "Off from the next load"
            else modeNote = "Change it on the title screen" end
        end
        modUI.Label("Status", resaveMsg and "Off (safety fallback)" or modeNote or stateText(),
                    ((status.estado == "no_instalado" or status.estado == "sin_comprobador") and status.detalle) or STATE_TIP[status.estado] or "")
        local _, sd = modUI.Toggle("Details", showDetails, "Technical information and a stopwatch for loads and saves.", DETAIL_NAMES, DETAIL_MSGS, true)
        showDetails = sd
        if not showDetails then return end
        modUI.Header("Details")
        modUI.Label("Mode", status.modo or "-")
        modUI.Label("Info", status.detalle or "-")
        modUI.Label("Wait after saving", waitText(), "The game blocked for 1 s even after the save had finished.\nTo keep it: add a line \"keep_save_wait\" to rise_fast.txt.")
        modUI.Label("Save checker", status.comprobador or "-", "After every save the plugin reads the file back and decrypts it fully, as the game does when loading.\nIf it is not ready, the game saves with its own code.")
        modUI.Label("Files checked", num(status.archivos_comprobados), "Copies of checked files are in reframework/data/rise_fast_backups.")
        modUI.Label("Last check", status.comprobacion or "-")
        if resaveMsg then modUI.Label("Warning", resaveMsg) end
        modUI.Label("Last operation", status.ultima or "-")
        modUI.Header("Stopwatch")
        modUI.Label("Last load", lastLoad or "-", "From picking the character on the title screen until you can move.")
        modUI.Label("Average load, on", avgText(true, "load"), "Average of the recent loads (count in brackets).")
        modUI.Label("Average load, off", avgText(false, "load"), "Average of the recent loads (count in brackets).")
        modUI.Label("Last save", lastSave or "-", "While the game shows it is saving.")
        modUI.Label("Average save, on", avgText(true, "save"), "Average of the recent saves.")
        modUI.Label("Average save, off", avgText(false, "save"), "Average of the recent saves.")
        if modUI.Button("Clear times", "<COL YEL>Clear</COL>", false, "Start measuring again.") then resetTimes() end
    end)
end

-- ---------------------------------------------------------------- REFramework window
re.on_draw_ui(function()
    if imgui.tree_node("Rise Fast Save & Load") then
        refresh()
        local title = atTitle()
        local ch, on = imgui.checkbox("Rise Fast Save & Load on" .. (title and "" or "  (can only be changed on the title screen)"), modeActive)
        if ch and title and on ~= modeActive then setMode(on) end
        imgui.text("Status: " .. (resaveMsg and "Off (safety fallback)" or stateText()))
        if status and (status.estado == "no_instalado" or status.estado == "sin_comprobador") then imgui.text(tostring(status.detalle or "")) end
        if imgui.tree_node("Details") then
            if status then
                imgui.text("Mode: " .. tostring(status.modo or "-"))
                imgui.text("Info: " .. tostring(status.detalle or "-"))
                imgui.text("Wait after saving: " .. waitText() .. "   (skipped " .. waitsCut .. " times)")
                imgui.text("Blocks saved: " .. num(status.bloques_guardados) .. "   loaded: " .. num(status.bloques_cargados) .. "   fallbacks: " .. num(status.fallos))
                imgui.text("Last operation: " .. tostring(status.ultima or "-"))
                imgui.text("Save checker: " .. tostring(status.comprobador or "-") .. "   files checked: " .. num(status.archivos_comprobados))
                imgui.text("Last check: " .. tostring(status.comprobacion or "-"))
                if resaveMsg then imgui.text("WARNING: " .. resaveMsg) end
            end
            imgui.text("Load:  last " .. (lastLoad or "-") .. "   average on " .. avgText(true, "load") .. "   off " .. avgText(false, "load"))
            imgui.text("Save:  last " .. (lastSave or "-") .. "   average on " .. avgText(true, "save") .. "   off " .. avgText(false, "save"))
            if imgui.button("Clear times") then resetTimes() end
            imgui.tree_pop()
        end
        imgui.tree_pop()
    end
end)
