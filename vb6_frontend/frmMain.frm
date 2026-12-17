VERSION 5.00
Begin VB.Form frmMain 
   BorderStyle     =   1  'Fixed Single
   Caption         =   "An AV"
   ClientHeight    =   10200
   ClientLeft      =   45
   ClientTop       =   330
   ClientWidth     =   15000
   LinkTopic       =   "Form1"
   MaxButton       =   0   'False
   MinButton       =   -1  'True
   ScaleHeight     =   10200
   ScaleWidth      =   15000
   StartUpPosition =   2  'CenterScreen
   Begin VB.Timer tmrPoll 
      Interval        =   3000
      Left            =   120
      Top             =   120
   End
   Begin VB.Timer tmrStartup 
      Interval        =   1000
      Left            =   120
      Top             =   600
   End
End
Attribute VB_Name = "frmMain"
Attribute VB_GlobalNameSpace = False
Attribute VB_Creatable = False
Attribute VB_PredeclaredId = True
Attribute VB_Exposed = False
Option Explicit

Private lblTitle As Label
Private lblSubtitle As Label
Private lblStatus As Label
Private lblEngine As Label
Private lblAdmin As Label
Private lblSidebarStatus As Label
Private lblStatThreats As Label
Private lblStatThreatsSub As Label
Private lblStatSignatures As Label
Private lblStatSignaturesSub As Label
Private lblStatQuarantine As Label
Private lblStatQuarantineSub As Label
Private lblStatScanned As Label
Private lblStatScannedSub As Label
Private pgDashboard As Frame
Private pgScan As Frame
Private pgQuarantine As Frame
Private pgShields As Frame
Private pgNetwork As Frame
Private pgTools As Frame
Private pgLogs As Frame
Private pgSettings As Frame
Private chkShield(0 To 6) As CheckBox
Private lblShieldState(0 To 6) As Label
Private lblShieldDetail(0 To 6) As Label
Private mShieldRunning(0 To 6) As Boolean
Private chkShieldPage(0 To 6) As CheckBox
Private lblShieldPageState(0 To 6) As Label
Private lblNetConn As Label
Private lblNetBlack As Label
Private lblNetRules As Label
Private optScan(0 To 3) As OptionButton
Private txtScanPath As TextBox
Private picProgress As PictureBox
Private lblProgressText As Label
Private lblScanStatus As Label
Private lblScanCounts As Label
Private lblScanPath As Label
Private lblScanDetail As Label
Private lstScanResults As ListBox
Private lstRecent As ListBox
Private lstQuarantine As ListBox
Private lstNetwork As ListBox
Private lstJunk As ListBox
Private lstDetections As ListBox
Private lstSchedules As ListBox
Private lstWhitelist As ListBox
Private lblQuarantineStatus As Label
Private lblCanary As Label
Private lblPersistence As Label
Private lblHosts As Label
Private lblPrivacy As Label
Private lblUsb As Label
Private lblNetworkStats As Label
Private lblJunkStatus As Label
Private lblLogsStatus As Label
Private lblSettingsStatus As Label
Private lblSchedulesStatus As Label
Private lblWhitelistStatus As Label
Private lblAppUpdateStatus As Label
Private txtVtKey As TextBox
Private chkVt As CheckBox
Private txtThreads As TextBox
Private txtMaxMb As TextBox
Private chkDeep As CheckBox
Private chkAutoQuarantine As CheckBox
Private txtSigUrl As TextBox
Private txtYaraUrl As TextBox
Private chkUpdate As CheckBox
Private txtUpdateHours As TextBox
Private chkCloseTray As CheckBox
Private chkNotifications As CheckBox
Private chkStartMin As CheckBox
Private txtExclusions As TextBox
Private txtShredPath As TextBox
Private cboPasses As ComboBox
Private cboLogFilter As ComboBox
Private txtScheduleName As TextBox
Private cboScheduleType As ComboBox
Private cboScheduleFreq As ComboBox
Private txtScheduleTime As TextBox
Private cboScheduleWeekday As ComboBox
Private mButtons As Collection
Private mToggles As Collection
Private mNavButtons(0 To 7) As CommandButton
Private mQuarantineIds() As Long
Private mNetworkPids() As Long
Private mScheduleIds() As Long
Private mWhitelistIds() As Long
Private mJunkLabels() As String
Private mToast As frmToast
Private mLastEvent As Long
Private mPollCounter As Long

Private Sub Form_Load()
    Dim index As Long
    On Error GoTo failed
    WriteDefaultConfig
    Me.Caption = APP_NAME & " " & APP_VERSION
    Me.BackColor = COL_BG
    Set mButtons = New Collection
    Set mToggles = New Collection
    BuildUi
    TrayInit Me.hWnd
    If StartMinimized() Then Me.Hide
    If StartEngine() Then
        lblEngine.Caption = "Engine: starting Python bridge..."
        tmrStartup.Enabled = True
    Else
        lblEngine.Caption = "Engine: " & LastEngineError
        tmrStartup.Enabled = False
        ShowError "Python engine could not be started." & vbCrLf & vbCrLf & LastEngineError
    End If
    Exit Sub
failed:
    ShowError "Failed to initialise the window: " & Err.Description
End Sub

Private Sub Form_QueryUnload(Cancel As Integer, UnloadMode As Integer)
    If gExiting Then Exit Sub
    If CloseToTray() And gTrayEnabled Then
        Cancel = 1
        Me.Hide
        TrayNotify "An AV", "Still protecting this computer in the background."
    End If
End Sub

Private Sub Form_Unload(Cancel As Integer)
    On Error Resume Next
    gExiting = True
    TrayRemove
    StopEngine
    On Error Resume Next
    If Not mToast Is Nothing Then Unload mToast
    Set mToast = Nothing
End Sub

Public Sub ShowFromTray()
    On Error Resume Next
    Me.Show
    Me.WindowState = vbNormal
    Me.ZOrder 0
    Me.SetFocus
End Sub

Public Sub TrayCommand(ByVal command As Long)
    Select Case command
        Case 1001
            ShowFromTray
        Case 1002
            StartScan "quick"
        Case 1003
            ToggleShield 0, Not mShieldRunning(0)
        Case 1004
            gExiting = True
            Unload Me
    End Select
End Sub

Private Sub BuildUi()
    Dim sidebar As Frame
    Dim i As Long
    Dim keys As Variant
    Dim labels As Variant
    Dim button As CommandButton
    Dim glyphs As Variant
    Set sidebar = AddFrame(Me, "fraSidebar", 0, 0, 2600, 10200, COL_SURFACE)
    AddLabel sidebar, "lblLogo", "AV", 220, 300, 600, 600, 26, True, COL_ACCENT
    AddLabel sidebar, "lblBrand", "AN AV", 220, 900, 2200, 300, 13, True, COL_TEXT
    AddLabel sidebar, "lblBrandSub", "SECURITY SUITE", 220, 1200, 2200, 240, 8, True, COL_MUTED
    keys = Array("dashboard", "scan", "quarantine", "shields", "network", "tools", "logs", "settings")
    labels = Array("Dashboard", "Scan", "Quarantine", "Shields", "Network", "Tools", "Logs", "Settings")
    glyphs = Array("[]", "/", "Q", "S", "N", "T", "L", "*")
    For i = 0 To 7
        Set button = AddButton(sidebar, "cmdNav" & CStr(i), "  " & glyphs(i) & "   " & labels(i), _
                               160, 1700 + i * 560, 2280, 460, COL_SURFACE, COL_MUTED, False)
        RegisterButton "nav_" & keys(i), button
        Set mNavButtons(i) = button
    Next i
    Set lblSidebarStatus = AddLabel(sidebar, "lblSidebarStatus", "Starting...", 220, 8800, 2200, 300, 9, True, COL_AMBER)
    AddLabel sidebar, "lblVersion", "Version " & APP_VERSION, 220, 9120, 2200, 240, 8, False, COL_MUTED
    Set lblAdmin = AddLabel(sidebar, "lblAdmin", "Standard user", 220, 9360, 2200, 240, 8, False, COL_AMBER)
    Set button = AddButton(sidebar, "cmdSideQuick", "Quick scan", 180, 9700, 2240, 460, COL_ACCENT, COL_TEXT, True)
    RegisterButton "scan_quick", button
    Set lblTitle = AddLabel(Me, "lblTitle", "Dashboard", 2900, 260, 7000, 500, 20, True, COL_TEXT)
    Set lblSubtitle = AddLabel(Me, "lblSubtitle", "System status and protection overview", 2900, 760, 7600, 300, 9, False, COL_MUTED)
    Set lblStatus = AddLabel(Me, "lblStatus", "Starting...", 10300, 300, 4300, 400, 11, True, COL_AMBER)
    lblStatus.Alignment = 1
    Set lblEngine = AddLabel(Me, "lblEngine", "Engine: offline", 2900, 1040, 9000, 260, 8, False, COL_MUTED)
    Set pgDashboard = AddFrame(Me, "pgDashboard", 2900, 1350, 11800, 8650, COL_BG)
    Set pgScan = AddFrame(Me, "pgScan", 2900, 1350, 11800, 8650, COL_BG)
    Set pgQuarantine = AddFrame(Me, "pgQuarantine", 2900, 1350, 11800, 8650, COL_BG)
    Set pgShields = AddFrame(Me, "pgShields", 2900, 1350, 11800, 8650, COL_BG)
    Set pgNetwork = AddFrame(Me, "pgNetwork", 2900, 1350, 11800, 8650, COL_BG)
    Set pgTools = AddFrame(Me, "pgTools", 2900, 1350, 11800, 8650, COL_BG)
    Set pgLogs = AddFrame(Me, "pgLogs", 2900, 1350, 11800, 8650, COL_BG)
    Set pgSettings = AddFrame(Me, "pgSettings", 2900, 1350, 11800, 8650, COL_BG)
    BuildDashboard
    BuildScan
    BuildQuarantine
    BuildShields
    BuildNetwork
    BuildTools
    BuildLogs
    BuildSettings
    ShowPage "dashboard"
End Sub

Private Sub RegisterButton(ByVal key As String, ByVal button As CommandButton)
    Dim handler As clsCtl
    Set handler = New clsCtl
    Set handler.Btn = button
    handler.Key = key
    mButtons.Add handler
End Sub

Private Sub RegisterToggle(ByVal key As String, ByVal check As CheckBox)
    Dim handler As clsToggle
    Set handler = New clsToggle
    Set handler.Chk = check
    handler.Key = key
    mToggles.Add handler
End Sub

Public Sub DispatchButton(ByVal key As String)
    Select Case key
        Case "nav_dashboard"
            ShowPage "dashboard"
        Case "nav_scan"
            ShowPage "scan"
        Case "nav_quarantine"
            ShowPage "quarantine"
        Case "nav_shields"
            ShowPage "shields"
        Case "nav_network"
            ShowPage "network"
        Case "nav_tools"
            ShowPage "tools"
        Case "nav_logs"
            ShowPage "logs"
        Case "nav_settings"
            ShowPage "settings"
        Case "scan_quick"
            StartScan "quick"
        Case "scan_full"
            StartScan "full"
        Case "scan_boot"
            StartScan "boot"
        Case "scan_start"
            StartScan SelectedScanType()
        Case "scan_browse"
            BrowseScanFolder
        Case "scan_pause"
            PauseResumeScan
        Case "scan_stop"
            StopScan
        Case "quarantine_refresh"
            LoadQuarantine
        Case "quarantine_restore"
            RestoreQuarantine
        Case "quarantine_delete"
            DeleteQuarantine
        Case "shields_reload"
            PostAction "/api/shields/reload_realtime", ""
        Case "usb_scan"
            ScanUsb
        Case "canary_redeploy"
            PostAction "/api/shields/redeploy_canaries", ""
        Case "canary_test"
            PostAction "/api/shields/simulate_tamper", ""
        Case "hosts_restore"
            PostAction "/api/shields/hosts_restore", ""
        Case "hosts_accept"
            PostAction "/api/shields/hosts_accept", ""
        Case "privacy_refresh"
            LoadStatus
        Case "network_refresh"
            LoadNetwork
        Case "network_kill"
            KillNetworkProcess
        Case "network_reload"
            PostAction "/api/network/reload", ""
        Case "tools_browse"
            BrowseShredFile
        Case "tools_shred"
            ShredFile
        Case "junk_scan"
            ScanJunk
        Case "junk_clean"
            CleanJunk False
        Case "junk_clean_all"
            CleanJunk True
        Case "logs_refresh"
            LoadDetections
        Case "settings_save"
            SaveSettings
        Case "settings_test_vt"
            TestVirusTotal
        Case "settings_update_sig"
            UpdateSignatures
        Case "settings_update_yara"
            UpdateYara
        Case "settings_app_update"
            CheckAppUpdate
        Case "schedule_add"
            AddSchedule
        Case "schedule_delete"
            DeleteSchedule
        Case "schedule_run"
            RunSchedule
        Case "whitelist_add"
            AddWhitelist
        Case "whitelist_remove"
            RemoveWhitelist
    End Select
End Sub

Public Sub DispatchToggle(ByVal key As String, ByVal value As Integer)
    Dim index As Long
    If gSyncToggles Then Exit Sub
    index = ShieldIndex(key)
    If index >= 0 Then ToggleShield index, (value = 1)
End Sub

Private Function ShieldIndex(ByVal key As String) As Long
    Select Case key
        Case "realtime"
            ShieldIndex = 0
        Case "usb_guard"
            ShieldIndex = 1
        Case "ransomware_shield"
            ShieldIndex = 2
        Case "persistence_guard"
            ShieldIndex = 3
        Case "hosts_shield"
            ShieldIndex = 4
        Case "privacy_guard"
            ShieldIndex = 5
        Case "network_monitor"
            ShieldIndex = 6
        Case Else
            ShieldIndex = -1
    End Select
End Function

Private Function ShieldKey(ByVal index As Long) As String
    Select Case index
        Case 0
            ShieldKey = "realtime"
        Case 1
            ShieldKey = "usb_guard"
        Case 2
            ShieldKey = "ransomware_shield"
        Case 3
            ShieldKey = "persistence_guard"
        Case 4
            ShieldKey = "hosts_shield"
        Case 5
            ShieldKey = "privacy_guard"
        Case 6
            ShieldKey = "network_monitor"
    End Select
End Function

Private Sub ShowPage(ByVal key As String)
    Dim i As Long
    Dim keys As Variant
    pgDashboard.Visible = False
    pgScan.Visible = False
    pgQuarantine.Visible = False
    pgShields.Visible = False
    pgNetwork.Visible = False
    pgTools.Visible = False
    pgLogs.Visible = False
    pgSettings.Visible = False
    Select Case key
        Case "dashboard"
            pgDashboard.Visible = True
            lblTitle.Caption = "Dashboard"
            lblSubtitle.Caption = "System status and protection overview"
        Case "scan"
            pgScan.Visible = True
            lblTitle.Caption = "Scan"
            lblSubtitle.Caption = "Quick, full, custom and logon-time scans"
        Case "quarantine"
            pgQuarantine.Visible = True
            lblTitle.Caption = "Quarantine"
            lblSubtitle.Caption = "Encrypted isolation vault"
        Case "shields"
            pgShields.Visible = True
            lblTitle.Caption = "Shields"
            lblSubtitle.Caption = "Background protection modules"
        Case "network"
            pgNetwork.Visible = True
            lblTitle.Caption = "Network"
            lblSubtitle.Caption = "Active connections and IP blacklist"
        Case "tools"
            pgTools.Visible = True
            lblTitle.Caption = "Security tools"
            lblSubtitle.Caption = "File shredder and junk cleaner"
        Case "logs"
            pgLogs.Visible = True
            lblTitle.Caption = "Detection log"
            lblSubtitle.Caption = "Threat history and actions taken"
        Case "settings"
            pgSettings.Visible = True
            lblTitle.Caption = "Settings"
            lblSubtitle.Caption = "Cloud intelligence, scan tuning and schedules"
    End Select
    gCurrentPage = key
    keys = Array("dashboard", "scan", "quarantine", "shields", "network", "tools", "logs", "settings")
    For i = 0 To 7
        If keys(i) = key Then
            mNavButtons(i).BackColor = COL_SURFACE_ALT
            mNavButtons(i).ForeColor = COL_TEXT
        Else
            mNavButtons(i).BackColor = COL_SURFACE
            mNavButtons(i).ForeColor = COL_MUTED
        End If
    Next i
    RefreshPage key
End Sub

Private Sub RefreshPage(ByVal key As String)
    Select Case key
        Case "dashboard"
            LoadStatus
            LoadRecent
        Case "scan"
            LoadStatus
            LoadScanResults
        Case "quarantine"
            LoadQuarantine
        Case "shields"
            LoadStatus
        Case "network"
            LoadNetwork
        Case "tools"
            LoadJunk
        Case "logs"
            LoadDetections
        Case "settings"
            LoadSettings
            LoadSchedules
            LoadWhitelist
    End Select
End Sub

Private Sub ShowToast(ByVal title As String, ByVal message As String, ByVal level As String)
    On Error Resume Next
    If Not mToast Is Nothing Then Unload mToast
    Set mToast = New frmToast
    mToast.ShowToast title, message, level
End Sub

Private Sub ShowCriticalAlert(ByVal title As String, ByVal message As String)
    Dim dialog As frmAlert
    On Error Resume Next
    Set dialog = New frmAlert
    dialog.ShowCritical title, message
    Unload dialog
    Set dialog = Nothing
End Sub

Private Sub PostAction(ByVal path As String, ByVal body As String)
    Dim response As String
    response = HttpPost(path, body)
    If ApiOk(response) Then
        ShowToast "An AV", ApiMessage(response), "success"
    Else
        ShowToast "An AV", ApiMessage(response), "error"
    End If
    LoadStatus
End Sub

Private Sub BuildDashboard()
    Dim card As Frame
    Dim i As Long
    Dim names As Variant
    Dim keys As Variant
    Dim check As CheckBox
    Dim button As CommandButton
    names = Array("Real-time protection", "USB guard", "Ransomware shield", _
                  "Persistence guard", "Hosts shield", "Privacy guard", "Network monitor")
    keys = Array("realtime", "usb_guard", "ransomware_shield", "persistence_guard", _
                 "hosts_shield", "privacy_guard", "network_monitor")
    Set card = AddFrame(pgDashboard, "fraCard1", 0, 0, 2800, 1200, COL_SURFACE)
    AddLabel card, "lblCard1Title", "Threats blocked", 180, 120, 2400, 250, 9, False, COL_MUTED
    Set lblStatThreats = AddLabel(card, "lblStatThreats", "0", 180, 380, 2400, 420, 22, True, COL_RED)
    Set lblStatThreatsSub = AddLabel(card, "lblStatThreatsSub", "all time", 180, 830, 2400, 220, 8, False, COL_MUTED)
    Set card = AddFrame(pgDashboard, "fraCard2", 2950, 0, 2800, 1200, COL_SURFACE)
    AddLabel card, "lblCard2Title", "Signatures", 180, 120, 2400, 250, 9, False, COL_MUTED
    Set lblStatSignatures = AddLabel(card, "lblStatSignatures", "0", 180, 380, 2400, 420, 22, True, COL_ACCENT)
    Set lblStatSignaturesSub = AddLabel(card, "lblStatSignaturesSub", "local database", 180, 830, 2400, 220, 8, False, COL_MUTED)
    Set card = AddFrame(pgDashboard, "fraCard3", 5900, 0, 2800, 1200, COL_SURFACE)
    AddLabel card, "lblCard3Title", "Quarantined", 180, 120, 2400, 250, 9, False, COL_MUTED
    Set lblStatQuarantine = AddLabel(card, "lblStatQuarantine", "0", 180, 380, 2400, 420, 22, True, COL_AMBER)
    Set lblStatQuarantineSub = AddLabel(card, "lblStatQuarantineSub", "files in vault", 180, 830, 2400, 220, 8, False, COL_MUTED)
    Set card = AddFrame(pgDashboard, "fraCard4", 8850, 0, 2950, 1200, COL_SURFACE)
    AddLabel card, "lblCard4Title", "Last scan", 180, 120, 2550, 250, 9, False, COL_MUTED
    Set lblStatScanned = AddLabel(card, "lblStatScanned", "0", 180, 380, 2550, 420, 22, True, COL_GREEN)
    Set lblStatScannedSub = AddLabel(card, "lblStatScannedSub", "files checked", 180, 830, 2550, 220, 8, False, COL_MUTED)
    Set card = AddFrame(pgDashboard, "fraShieldCard", 0, 1400, 5800, 3300, COL_SURFACE)
    AddLabel card, "lblShieldTitle", "Protection modules", 180, 120, 5400, 300, 12, True, COL_TEXT
    For i = 0 To 6
        Set check = AddCheck(card, "chkShield" & CStr(i), CStr(names(i)), 180, 520 + i * 380, 2400, 320)
        RegisterToggle CStr(keys(i)), check
        Set chkShield(i) = check
        Set lblShieldState(i) = AddLabel(card, "lblShieldState" & CStr(i), "OFF", 2650, 540 + i * 380, 600, 260, 9, True, COL_RED)
        Set lblShieldDetail(i) = AddLabel(card, "lblShieldDetail" & CStr(i), "disabled", 3300, 540 + i * 380, 2300, 260, 8, False, COL_MUTED)
    Next i
    Set card = AddFrame(pgDashboard, "fraActions", 6000, 1400, 5800, 1700, COL_SURFACE)
    AddLabel card, "lblActionsTitle", "Quick actions", 180, 120, 5400, 300, 12, True, COL_TEXT
    Set button = AddButton(card, "cmdQuick", "Quick scan", 180, 600, 1700, 420, COL_ACCENT, COL_TEXT, True)
    RegisterButton "scan_quick", button
    Set button = AddButton(card, "cmdFull", "Full scan", 1980, 600, 1700, 420, COL_SURFACE_ALT, COL_TEXT, False)
    RegisterButton "scan_full", button
    Set button = AddButton(card, "cmdBoot", "Boot scan", 3780, 600, 1700, 420, COL_SURFACE_ALT, COL_TEXT, False)
    RegisterButton "scan_boot", button
    AddLabel card, "lblActionsHint", "Scans run in the Python engine; progress appears on the Scan page.", 180, 1150, 5400, 300, 8, False, COL_MUTED
    Set card = AddFrame(pgDashboard, "fraRecent", 0, 4900, 11800, 3500, COL_SURFACE)
    AddLabel card, "lblRecentTitle", "Recent detections", 180, 120, 5400, 300, 12, True, COL_TEXT
    Set lstRecent = AddList(card, "lstRecent", 180, 500, 11400, 2800)
End Sub

Private Sub BuildScan()
    Dim card As Frame
    Dim i As Long
    Dim captions As Variant
    Dim button As CommandButton
    captions = Array("Quick", "Full", "Custom", "Boot")
    Set card = AddFrame(pgScan, "fraScanOptions", 0, 0, 11800, 1100, COL_SURFACE)
    AddLabel card, "lblScanOptions", "Scan type", 180, 100, 2000, 250, 9, False, COL_MUTED
    For i = 0 To 3
        Set optScan(i) = AddOption(card, "optScan" & CStr(i), CStr(captions(i)), 180 + i * 1400, 380, 1300, 300, (i = 0))
    Next i
    Set txtScanPath = AddText(card, "txtScanPath", 180, 760, 6900, 300)
    Set button = AddButton(card, "cmdScanBrowse", "Browse", 7160, 760, 900, 320, COL_SURFACE_ALT, COL_TEXT, False)
    RegisterButton "scan_browse", button
    Set button = AddButton(card, "cmdScanStart", "Start scan", 8140, 760, 1000, 320, COL_ACCENT, COL_TEXT, True)
    RegisterButton "scan_start", button
    Set button = AddButton(card, "cmdScanPause", "Pause", 9220, 760, 900, 320, COL_SURFACE_ALT, COL_TEXT, False)
    RegisterButton "scan_pause", button
    Set button = AddButton(card, "cmdScanStop", "Stop", 10200, 760, 900, 320, COL_SURFACE_ALT, COL_TEXT, False)
    RegisterButton "scan_stop", button
    Set card = AddFrame(pgScan, "fraScanProgress", 0, 1200, 11800, 1500, COL_SURFACE)
    Set lblScanStatus = AddLabel(card, "lblScanStatus", "Idle", 180, 120, 2000, 300, 11, True, COL_MUTED)
    Set lblScanCounts = AddLabel(card, "lblScanCounts", "0 / 0 files", 2200, 120, 4000, 300, 9, False, COL_TEXT)
    Set lblScanDetail = AddLabel(card, "lblScanDetail", "", 6400, 120, 5200, 300, 9, False, COL_MUTED)
    Set picProgress = AddProgress(card, "picProgress", 180, 520, 11400, 300)
    Set lblProgressText = AddLabel(card, "lblProgressText", "No scan running.", 180, 900, 11400, 300, 8, False, COL_MUTED)
    Set card = AddFrame(pgScan, "fraScanResults", 0, 2800, 11800, 5700, COL_SURFACE)
    AddLabel card, "lblScanResultsTitle", "Detections from this session", 180, 120, 5400, 300, 12, True, COL_TEXT
    Set lstScanResults = AddList(card, "lstScanResults", 180, 500, 11400, 5000)
End Sub

Private Sub BuildQuarantine()
    Dim card As Frame
    Dim button As CommandButton
    Set card = AddFrame(pgQuarantine, "fraQuarantine", 0, 0, 11800, 6500, COL_SURFACE)
    AddLabel card, "lblQuarantineTitle", "Quarantined files", 180, 120, 5400, 300, 12, True, COL_TEXT
    AddLabel card, "lblQuarantineHint", "Files are encrypted and cannot execute while stored here.", 180, 440, 8000, 250, 8, False, COL_MUTED
    Set lstQuarantine = AddList(card, "lstQuarantine", 180, 760, 11400, 5500)
    Set lblQuarantineStatus = AddLabel(pgQuarantine, "lblQuarantineStatus", "0 files", 180, 6700, 5000, 300, 9, False, COL_MUTED)
    Set button = AddButton(pgQuarantine, "cmdQuarantineRefresh", "Refresh", 7000, 6650, 1200, 380, COL_SURFACE_ALT, COL_TEXT, False)
    RegisterButton "quarantine_refresh", button
    Set button = AddButton(pgQuarantine, "cmdQuarantineRestore", "Restore selected", 8300, 6650, 1600, 380, COL_ACCENT, COL_TEXT, True)
    RegisterButton "quarantine_restore", button
    Set button = AddButton(pgQuarantine, "cmdQuarantineDelete", "Delete permanently", 10000, 6650, 1700, 380, COL_SURFACE_ALT, COL_RED, False)
    RegisterButton "quarantine_delete", button
    AddLabel pgQuarantine, "lblQuarantineWarning", "Restore verifies the SHA-256 hash before writing the file back. Deletion overwrites the container first.", 180, 7200, 11400, 300, 8, False, COL_MUTED
End Sub

Private Sub BuildShields()
    Dim card As Frame
    Dim i As Long
    Dim names As Variant
    Dim keys As Variant
    Dim check As CheckBox
    Dim button As CommandButton
    names = Array("Real-time protection", "USB guard", "Ransomware shield", _
                  "Persistence guard", "Hosts shield", "Privacy guard", "Network monitor")
    keys = Array("realtime", "usb_guard", "ransomware_shield", "persistence_guard", _
                 "hosts_shield", "privacy_guard", "network_monitor")
    Set card = AddFrame(pgShields, "fraShieldToggles", 0, 0, 5800, 5600, COL_SURFACE)
    AddLabel card, "lblShieldPageTitle", "Protection modules", 180, 120, 5400, 300, 12, True, COL_TEXT
    For i = 0 To 6
        Set check = AddCheck(card, "chkShieldPage" & CStr(i), CStr(names(i)), 180, 560 + i * 620, 3600, 360)
        RegisterToggle CStr(keys(i)), check
        Set chkShieldPage(i) = check
        Set lblShieldPageState(i) = AddLabel(card, "lblShieldPageState" & CStr(i), "OFF", 4000, 580 + i * 620, 600, 280, 9, True, COL_RED)
        AddLabel card, "lblShieldPageHint" & CStr(i), "Background " & LCase$(names(i)), 4000, 840 + i * 620, 1500, 220, 8, False, COL_MUTED
    Next i
    Set card = AddFrame(pgShields, "fraShieldStatus", 6000, 0, 5800, 5600, COL_SURFACE)
    AddLabel card, "lblShieldStatusTitle", "Shield details", 180, 120, 5400, 300, 12, True, COL_TEXT
    Set lblCanary = AddLabel(card, "lblCanary", "Canary files: 0", 180, 500, 5400, 280, 9, False, COL_TEXT)
    Set lblPersistence = AddLabel(card, "lblPersistence", "Startup entries: 0", 180, 840, 5400, 280, 9, False, COL_TEXT)
    Set lblHosts = AddLabel(card, "lblHosts", "Hosts findings: 0", 180, 1180, 5400, 280, 9, False, COL_TEXT)
    Set lblPrivacy = AddLabel(card, "lblPrivacy", "Camera/mic users: 0", 180, 1520, 5400, 280, 9, False, COL_TEXT)
    Set lblUsb = AddLabel(card, "lblUsb", "Removable drives: 0", 180, 1860, 5400, 280, 9, False, COL_TEXT)
    Set lblNetworkStats = AddLabel(card, "lblNetworkStats", "Connections: 0", 180, 2200, 5400, 280, 9, False, COL_TEXT)
    Set button = AddButton(card, "cmdShieldReload", "Reload real-time", 180, 2700, 1700, 380, COL_SURFACE_ALT, COL_TEXT, False)
    RegisterButton "shields_reload", button
    Set button = AddButton(card, "cmdUsbScan", "Scan USB drives", 1980, 2700, 1700, 380, COL_SURFACE_ALT, COL_TEXT, False)
    RegisterButton "usb_scan", button
    Set button = AddButton(card, "cmdCanaryRedeploy", "Redeploy canaries", 180, 3200, 1700, 380, COL_SURFACE_ALT, COL_TEXT, False)
    RegisterButton "canary_redeploy", button
    Set button = AddButton(card, "cmdCanaryTest", "Simulate tamper", 1980, 3200, 1700, 380, COL_SURFACE_ALT, COL_AMBER, False)
    RegisterButton "canary_test", button
    Set button = AddButton(card, "cmdHostsRestore", "Restore hosts", 180, 3700, 1700, 380, COL_SURFACE_ALT, COL_TEXT, False)
    RegisterButton "hosts_restore", button
    Set button = AddButton(card, "cmdHostsAccept", "Accept hosts", 1980, 3700, 1700, 380, COL_SURFACE_ALT, COL_TEXT, False)
    RegisterButton "hosts_accept", button
    AddLabel card, "lblShieldHint", "Registry HKLM, hosts restore and full network details need administrator rights.", 180, 4300, 5400, 500, 8, False, COL_MUTED
End Sub

Private Sub BuildNetwork()
    Dim card As Frame
    Dim button As CommandButton
    Set card = AddFrame(pgNetwork, "fraNetStats", 0, 0, 11800, 900, COL_SURFACE)
    Set lblNetConn = AddLabel(card, "lblNetConn", "Connections: 0", 180, 260, 3000, 300, 10, True, COL_TEXT)
    Set lblNetBlack = AddLabel(card, "lblNetBlack", "Blacklisted: 0", 3400, 260, 3000, 300, 10, True, COL_RED)
    Set lblNetRules = AddLabel(card, "lblNetRules", "Blacklist rules: 0", 6600, 260, 3000, 300, 10, True, COL_MUTED)
    Set card = AddFrame(pgNetwork, "fraNetList", 0, 1000, 11800, 6600, COL_SURFACE)
    AddLabel card, "lblNetTitle", "Active connections", 180, 120, 5400, 300, 12, True, COL_TEXT
    Set lstNetwork = AddList(card, "lstNetwork", 180, 500, 11400, 5900)
    Set button = AddButton(pgNetwork, "cmdNetRefresh", "Refresh", 7000, 7800, 1300, 380, COL_SURFACE_ALT, COL_TEXT, False)
    RegisterButton "network_refresh", button
    Set button = AddButton(pgNetwork, "cmdNetKill", "Kill process", 8400, 7800, 1400, 380, COL_SURFACE_ALT, COL_RED, False)
    RegisterButton "network_kill", button
    Set button = AddButton(pgNetwork, "cmdNetReload", "Reload blacklist", 9900, 7800, 1700, 380, COL_SURFACE_ALT, COL_TEXT, False)
    RegisterButton "network_reload", button
End Sub

Private Sub BuildTools()
    Dim card As Frame
    Dim button As CommandButton
    Set card = AddFrame(pgTools, "fraShred", 0, 0, 11800, 1700, COL_SURFACE)
    AddLabel card, "lblShredTitle", "File shredder", 180, 120, 5400, 300, 12, True, COL_TEXT
    AddLabel card, "lblShredHint", "Multi-pass overwrite. System folders and the application folder are protected.", 180, 430, 9000, 250, 8, False, COL_MUTED
    Set txtShredPath = AddText(card, "txtShredPath", 180, 760, 7000, 300)
    Set button = AddButton(card, "cmdShredBrowse", "Browse", 7260, 760, 900, 320, COL_SURFACE_ALT, COL_TEXT, False)
    RegisterButton "tools_browse", button
    Set cboPasses = AddCombo(card, "cboPasses", 8260, 760, 900)
    cboPasses.AddItem "1"
    cboPasses.AddItem "3"
    cboPasses.AddItem "5"
    cboPasses.AddItem "7"
    cboPasses.ListIndex = 1
    Set button = AddButton(card, "cmdShred", "Shred permanently", 9260, 760, 1700, 320, COL_SURFACE_ALT, COL_RED, True)
    RegisterButton "tools_shred", button
    AddLabel card, "lblShredPasses", "Passes", 8260, 1120, 900, 240, 8, False, COL_MUTED
    Set card = AddFrame(pgTools, "fraJunk", 0, 1900, 11800, 6100, COL_SURFACE)
    AddLabel card, "lblJunkTitle", "Junk and temp cleaner", 180, 120, 5400, 300, 12, True, COL_TEXT
    Set lstJunk = AddList(card, "lstJunk", 180, 500, 11400, 4600)
    Set button = AddButton(card, "cmdJunkScan", "Scan for junk", 180, 5300, 1500, 380, COL_ACCENT, COL_TEXT, True)
    RegisterButton "junk_scan", button
    Set button = AddButton(card, "cmdJunkCleanSelected", "Clean selected", 1780, 5300, 1500, 380, COL_SURFACE_ALT, COL_TEXT, False)
    RegisterButton "junk_clean", button
    Set button = AddButton(card, "cmdJunkCleanAll", "Clean all", 3380, 5300, 1200, 380, COL_SURFACE_ALT, COL_RED, False)
    RegisterButton "junk_clean_all", button
    Set lblJunkStatus = AddLabel(card, "lblJunkStatus", "Not scanned yet.", 4700, 5350, 6900, 300, 8, False, COL_MUTED)
End Sub

Private Sub BuildLogs()
    Dim card As Frame
    Dim button As CommandButton
    Set card = AddFrame(pgLogs, "fraLogFilters", 0, 0, 11800, 800, COL_SURFACE)
    AddLabel card, "lblLogFilter", "Filter", 180, 240, 600, 280, 9, False, COL_MUTED
    Set cboLogFilter = AddCombo(card, "cboLogFilter", 800, 220, 1600)
    cboLogFilter.AddItem "All"
    cboLogFilter.AddItem "Malicious"
    cboLogFilter.AddItem "Suspicious"
    cboLogFilter.ListIndex = 0
    Set button = AddButton(card, "cmdLogsRefresh", "Refresh", 2500, 200, 1200, 360, COL_ACCENT, COL_TEXT, True)
    RegisterButton "logs_refresh", button
    Set lblLogsStatus = AddLabel(card, "lblLogsStatus", "0 entries", 3900, 240, 5000, 280, 9, False, COL_MUTED)
    Set card = AddFrame(pgLogs, "fraLogList", 0, 900, 11800, 7600, COL_SURFACE)
    AddLabel card, "lblLogTitle", "Detection history", 180, 120, 5400, 300, 12, True, COL_TEXT
    Set lstDetections = AddList(card, "lstDetections", 180, 500, 11400, 6900)
End Sub

Private Sub BuildSettings()
    Dim card As Frame
    Dim button As CommandButton
    Set card = AddFrame(pgSettings, "fraVt", 0, 0, 5700, 1700, COL_SURFACE)
    AddLabel card, "lblVtTitle", "VirusTotal integration", 180, 120, 5400, 300, 12, True, COL_TEXT
    AddLabel card, "lblVtKey", "API key", 180, 450, 600, 260, 9, False, COL_MUTED
    Set txtVtKey = AddText(card, "txtVtKey", 800, 440, 3400, 300)
    Set chkVt = AddCheck(card, "chkVt", "Enable lookups", 800, 820, 2000, 300)
    Set button = AddButton(card, "cmdVtSave", "Save settings", 3000, 800, 1400, 340, COL_ACCENT, COL_TEXT, True)
    RegisterButton "settings_save", button
    Set button = AddButton(card, "cmdVtTest", "Test", 4500, 800, 900, 340, COL_SURFACE_ALT, COL_TEXT, False)
    RegisterButton "settings_test_vt", button
    Set lblSettingsStatus = AddLabel(card, "lblSettingsStatus", "", 800, 1220, 4600, 300, 8, False, COL_MUTED)
    Set card = AddFrame(pgSettings, "fraScanSettings", 0, 1800, 5700, 1700, COL_SURFACE)
    AddLabel card, "lblScanSettingsTitle", "Scan engine", 180, 120, 5400, 300, 12, True, COL_TEXT
    AddLabel card, "lblThreads", "Worker threads", 180, 450, 1300, 260, 9, False, COL_MUTED
    Set txtThreads = AddText(card, "txtThreads", 1550, 440, 700, 300)
    AddLabel card, "lblMaxMb", "Max file size (MB)", 180, 820, 1300, 260, 9, False, COL_MUTED
    Set txtMaxMb = AddText(card, "txtMaxMb", 1550, 810, 700, 300)
    Set chkDeep = AddCheck(card, "chkDeep", "Deep heuristics and YARA", 180, 1180, 2600, 300)
    Set chkAutoQuarantine = AddCheck(card, "chkAutoQuarantine", "Auto quarantine", 3000, 1180, 2200, 300)
    Set card = AddFrame(pgSettings, "fraUpdates", 0, 3600, 5700, 1900, COL_SURFACE)
    AddLabel card, "lblUpdatesTitle", "Signature and rule updates", 180, 120, 5400, 300, 12, True, COL_TEXT
    AddLabel card, "lblSigUrl", "Signature URL", 180, 450, 1200, 260, 9, False, COL_MUTED
    Set txtSigUrl = AddText(card, "txtSigUrl", 1450, 440, 4050, 300)
    AddLabel card, "lblYaraUrl", "YARA URL", 180, 800, 1200, 260, 9, False, COL_MUTED
    Set txtYaraUrl = AddText(card, "txtYaraUrl", 1450, 790, 4050, 300)
    Set chkUpdate = AddCheck(card, "chkUpdate", "Auto update", 180, 1180, 1800, 300)
    AddLabel card, "lblUpdateHours", "Hours", 2100, 1200, 500, 240, 9, False, COL_MUTED
    Set txtUpdateHours = AddText(card, "txtUpdateHours", 2600, 1180, 600, 300)
    Set button = AddButton(card, "cmdUpdateSig", "Update signatures", 3300, 1140, 1300, 340, COL_SURFACE_ALT, COL_TEXT, False)
    RegisterButton "settings_update_sig", button
    Set button = AddButton(card, "cmdUpdateYara", "Update YARA", 4650, 1140, 900, 340, COL_SURFACE_ALT, COL_TEXT, False)
    RegisterButton "settings_update_yara", button
    Set card = AddFrame(pgSettings, "fraExclusions", 0, 5600, 5700, 2000, COL_SURFACE)
    AddLabel card, "lblExclusionsTitle", "Scan exclusions", 180, 120, 5400, 300, 12, True, COL_TEXT
    AddLabel card, "lblExclusionsHint", "One absolute path or glob per line.", 180, 430, 5400, 240, 8, False, COL_MUTED
    Set txtExclusions = AddText(card, "txtExclusions", 180, 720, 5300, 900, True)
    AddLabel pgSettings, "lblAdminInfo", "Administrator rights are required for HKLM registry changes, hosts restore and full network details.", 180, 7800, 5500, 600, 8, False, COL_MUTED
    Set card = AddFrame(pgSettings, "fraSchedules", 6000, 0, 5800, 3100, COL_SURFACE)
    AddLabel card, "lblSchedulesTitle", "Scheduled scans", 180, 120, 5400, 300, 12, True, COL_TEXT
    Set txtScheduleName = AddText(card, "txtScheduleName", 180, 470, 1800, 300)
    Set cboScheduleType = AddCombo(card, "cboScheduleType", 2050, 470, 850)
    cboScheduleType.AddItem "Quick"
    cboScheduleType.AddItem "Full"
    cboScheduleType.AddItem "Custom"
    cboScheduleType.ListIndex = 0
    Set cboScheduleFreq = AddCombo(card, "cboScheduleFreq", 2950, 470, 950)
    cboScheduleFreq.AddItem "Daily"
    cboScheduleFreq.AddItem "Weekly"
    cboScheduleFreq.AddItem "Monthly"
    cboScheduleFreq.ListIndex = 0
    Set txtScheduleTime = AddText(card, "txtScheduleTime", 3950, 470, 550, 300)
    txtScheduleTime.Text = "02:00"
    Set cboScheduleWeekday = AddCombo(card, "cboScheduleWeekday", 4550, 470, 700)
    cboScheduleWeekday.AddItem "Mon"
    cboScheduleWeekday.AddItem "Tue"
    cboScheduleWeekday.AddItem "Wed"
    cboScheduleWeekday.AddItem "Thu"
    cboScheduleWeekday.AddItem "Fri"
    cboScheduleWeekday.AddItem "Sat"
    cboScheduleWeekday.AddItem "Sun"
    cboScheduleWeekday.ListIndex = 6
    Set button = AddButton(card, "cmdScheduleAdd", "Add", 180, 900, 900, 340, COL_ACCENT, COL_TEXT, True)
    RegisterButton "schedule_add", button
    Set lstSchedules = AddList(card, "lstSchedules", 180, 1320, 5400, 900)
    Set button = AddButton(card, "cmdScheduleRun", "Run now", 180, 2350, 1100, 340, COL_SURFACE_ALT, COL_TEXT, False)
    RegisterButton "schedule_run", button
    Set button = AddButton(card, "cmdScheduleDelete", "Delete selected", 1360, 2350, 1400, 340, COL_SURFACE_ALT, COL_RED, False)
    RegisterButton "schedule_delete", button
    Set lblSchedulesStatus = AddLabel(card, "lblSchedulesStatus", "", 2900, 2400, 2700, 260, 8, False, COL_MUTED)
    Set card = AddFrame(pgSettings, "fraWhitelist", 6000, 3200, 5800, 3100, COL_SURFACE)
    AddLabel card, "lblWhitelistTitle", "Whitelist", 180, 120, 5400, 300, 12, True, COL_TEXT
    Set lstWhitelist = AddList(card, "lstWhitelist", 180, 470, 5400, 1800)
    Set button = AddButton(card, "cmdWhitelistAdd", "Add file", 180, 2380, 1100, 340, COL_SURFACE_ALT, COL_TEXT, False)
    RegisterButton "whitelist_add", button
    Set button = AddButton(card, "cmdWhitelistRemove", "Remove selected", 1360, 2380, 1500, 340, COL_SURFACE_ALT, COL_RED, False)
    RegisterButton "whitelist_remove", button
    Set lblWhitelistStatus = AddLabel(card, "lblWhitelistStatus", "", 2950, 2430, 2600, 260, 8, False, COL_MUTED)
    Set card = AddFrame(pgSettings, "fraUiSettings", 6000, 6400, 5800, 1300, COL_SURFACE)
    AddLabel card, "lblUiTitle", "Interface and tray", 180, 120, 5400, 300, 12, True, COL_TEXT
    Set chkCloseTray = AddCheck(card, "chkCloseTray", "Close to tray", 180, 470, 2000, 300)
    Set chkNotifications = AddCheck(card, "chkNotifications", "Desktop notifications", 180, 800, 2400, 300)
    Set chkStartMin = AddCheck(card, "chkStartMin", "Start minimised", 3000, 470, 2000, 300)
    Set button = AddButton(card, "cmdSettingsSave", "Save all settings", 3600, 780, 1900, 380, COL_ACCENT, COL_TEXT, True)
    RegisterButton "settings_save", button
    Set card = AddFrame(pgSettings, "fraAppUpdate", 6000, 7750, 5800, 900, COL_SURFACE)
    AddLabel card, "lblAppUpdateTitle", "Application update", 180, 100, 5400, 260, 12, True, COL_TEXT
    AddLabel card, "lblAppUpdateVersion", "Installed version " & APP_VERSION, 180, 330, 2600, 240, 9, False, COL_MUTED
    Set button = AddButton(card, "cmdAppUpdate", "Check app update", 180, 560, 1800, 300, COL_SURFACE_ALT, COL_TEXT, False)
    RegisterButton "settings_app_update", button
    Set lblAppUpdateStatus = AddLabel(card, "lblAppUpdateStatus", "", 2100, 590, 3400, 260, 8, False, COL_MUTED)
End Sub

Private Sub tmrStartup_Timer()
    gStartupAttempts = gStartupAttempts + 1
    If PingEngine() Then
        gEngineReady = True
        tmrStartup.Enabled = False
        lblEngine.Caption = "Engine: connected"
        LoadStatus
        LoadSettings
        LoadSchedules
        LoadWhitelist
    ElseIf gStartupAttempts > 40 Then
        tmrStartup.Enabled = False
        lblEngine.Caption = "Engine: failed to start"
        ShowError "The Python bridge did not respond." & vbCrLf & vbCrLf & _
                  "Check that Python 3.11+ and requirements.txt are installed, then " & _
                  "set [engine] python/script in vb6_config.ini if needed." & vbCrLf & vbCrLf & _
                  LastApiError
    Else
        lblEngine.Caption = "Engine: starting... (" & CStr(gStartupAttempts) & ")"
    End If
End Sub

Private Sub tmrPoll_Timer()
    If Not gEngineReady Then Exit Sub
    ' Alternate the two HTTP calls instead of blocking the UI thread twice
    ' every tick. Both endpoints return quickly when the engine is healthy,
    ' and the short timeout keeps a busy scan from freezing the window.
    mPollCounter = mPollCounter + 1
    If (mPollCounter Mod 2) = 1 Then
        LoadStatus
    Else
        PollEvents
    End If
    If mPollCounter Mod 4 = 0 Then
        Select Case gCurrentPage
            Case "dashboard"
                LoadRecent
            Case "quarantine"
                LoadQuarantine
            Case "network"
                LoadNetwork
            Case "scan"
                LoadScanResults
            Case "logs"
                LoadDetections
            Case "tools"
                If Left$(lblJunkStatus.Caption, 8) = "Scanning" Then LoadJunk
        End Select
    End If
End Sub

Private Sub LoadStatus()
    Dim text As String
    Dim i As Long
    Dim active As Long
    Dim flags(0 To 6) As Long
    Dim statusText As String
    Dim scanStatus As String
    Dim percent As Double
    text = HttpGet("/api/status.txt", 2000)
    If Len(text) = 0 Then
        lblStatus.Caption = "Engine offline"
        lblStatus.ForeColor = COL_RED
        Exit Sub
    End If
    lblStatThreats.Caption = GetValue(text, "threats")
    lblStatThreatsSub.Caption = GetValue(text, "today") & " today"
    lblStatSignatures.Caption = GetValue(text, "signatures")
    lblStatQuarantine.Caption = GetValue(text, "quarantine")
    lblStatScanned.Caption = GetValue(text, "last_scan_files")
    lblStatScannedSub.Caption = GetValue(text, "last_scan_type") & " " & GetValue(text, "last_scan_status")
    lblQuarantineStatus.Caption = GetValue(text, "quarantine") & " files in the vault"
    flags(0) = SafeLong(GetValue(text, "shield_realtime"), 0)
    flags(1) = SafeLong(GetValue(text, "shield_usb_guard"), 0)
    flags(2) = SafeLong(GetValue(text, "shield_ransomware"), 0)
    flags(3) = SafeLong(GetValue(text, "shield_persistence"), 0)
    flags(4) = SafeLong(GetValue(text, "shield_hosts"), 0)
    flags(5) = SafeLong(GetValue(text, "shield_privacy"), 0)
    flags(6) = SafeLong(GetValue(text, "shield_network"), 0)
    gSyncToggles = True
    active = 0
    For i = 0 To 6
        mShieldRunning(i) = (flags(i) = 1)
        If mShieldRunning(i) Then
            chkShield(i).Value = 1
            chkShieldPage(i).Value = 1
            lblShieldState(i).Caption = "ON"
            lblShieldState(i).ForeColor = COL_GREEN
            lblShieldPageState(i).Caption = "ON"
            lblShieldPageState(i).ForeColor = COL_GREEN
            active = active + 1
        Else
            chkShield(i).Value = 0
            chkShieldPage(i).Value = 0
            lblShieldState(i).Caption = "OFF"
            lblShieldState(i).ForeColor = COL_RED
            lblShieldPageState(i).Caption = "OFF"
            lblShieldPageState(i).ForeColor = COL_RED
        End If
    Next i
    gSyncToggles = False
    lblShieldDetail(0).Caption = "watching downloads and user folders"
    lblShieldDetail(1).Caption = GetValue(text, "usb_devices") & " removable drives"
    lblShieldDetail(2).Caption = GetValue(text, "canaries") & " canary files"
    lblShieldDetail(3).Caption = GetValue(text, "persistence_entries") & " startup entries"
    lblShieldDetail(4).Caption = GetValue(text, "hosts_findings") & " findings"
    lblShieldDetail(5).Caption = GetValue(text, "privacy_active") & " active users"
    lblShieldDetail(6).Caption = GetValue(text, "network_connections") & " connections"
    lblCanary.Caption = "Canary files: " & GetValue(text, "canaries") & " in " & GetValue(text, "canary_folders") & " folders"
    lblPersistence.Caption = "Startup entries: " & GetValue(text, "persistence_entries") & " | pending: " & GetValue(text, "persistence_pending")
    lblHosts.Caption = "Hosts findings: " & GetValue(text, "hosts_findings") & " | " & GetValue(text, "hosts_path")
    lblPrivacy.Caption = "Camera/mic users: " & GetValue(text, "privacy_active")
    lblUsb.Caption = "Removable drives: " & GetValue(text, "usb_devices") & " | last scan: " & GetValue(text, "usb_last_files") & " files"
    lblNetworkStats.Caption = "Connections: " & GetValue(text, "network_connections") & " | blacklisted: " & GetValue(text, "network_blacklisted")
    lblNetConn.Caption = "Connections: " & GetValue(text, "network_connections")
    lblNetBlack.Caption = "Blacklisted: " & GetValue(text, "network_blacklisted")
    lblNetRules.Caption = "Blacklist rules: " & GetValue(text, "network_blacklist_entries")
    lblAdmin.Caption = IIf(GetValue(text, "admin") = "1", "Administrator", "Standard user")
    lblAdmin.ForeColor = IIf(GetValue(text, "admin") = "1", COL_GREEN, COL_AMBER)
    lblEngine.Caption = "Engine: connected | YARA: " & IIf(GetValue(text, "yara_loaded") = "1", "loaded", "unavailable")
    If active = 7 Then
        statusText = "Fully protected"
        lblStatus.ForeColor = COL_GREEN
    ElseIf active > 0 Then
        statusText = CStr(active) & "/7 shields active"
        lblStatus.ForeColor = COL_AMBER
    Else
        statusText = "Protection disabled"
        lblStatus.ForeColor = COL_RED
    End If
    lblStatus.Caption = statusText
    lblSidebarStatus.Caption = statusText
    lblSidebarStatus.ForeColor = lblStatus.ForeColor
    scanStatus = LCase$(GetValue(text, "scan_status"))
    lblScanStatus.Caption = UCase$(scanStatus)
    Select Case scanStatus
        Case "running"
            lblScanStatus.ForeColor = COL_ACCENT
        Case "paused"
            lblScanStatus.ForeColor = COL_AMBER
        Case "completed"
            lblScanStatus.ForeColor = COL_GREEN
        Case "error", "stopped"
            lblScanStatus.ForeColor = COL_RED
        Case Else
            lblScanStatus.ForeColor = COL_MUTED
    End Select
    lblScanCounts.Caption = GetValue(text, "scan_scanned") & " / " & GetValue(text, "scan_total") & _
                            " files  |  " & GetValue(text, "scan_threats") & " threats  |  " & _
                            GetValue(text, "scan_suspicious") & " suspicious"
    lblScanDetail.Caption = UCase$(GetValue(text, "scan_type")) & "  |  " & _
                            GetValue(text, "scan_elapsed") & " elapsed  |  ETA " & GetValue(text, "scan_eta")
    lblProgressText.Caption = GetValue(text, "scan_path")
    percent = SafeLong(GetValue(text, "scan_percent"), 0)
    SetProgress picProgress, percent
End Sub

Private Function SelectedScanType() As String
    If optScan(1).Value Then
        SelectedScanType = "full"
    ElseIf optScan(2).Value Then
        SelectedScanType = "custom"
    ElseIf optScan(3).Value Then
        SelectedScanType = "boot"
    Else
        SelectedScanType = "quick"
    End If
End Function

Private Sub StartScan(ByVal scanType As String)
    Dim path As String
    Dim response As String
    If Not gEngineReady Then
        ShowToast "Scan", "The Python engine is not ready yet.", "warning"
        Exit Sub
    End If
    If scanType = "custom" Then
        path = Trim$(txtScanPath.Text)
        If Len(path) = 0 Then
            path = PickFolder("Select a folder to scan")
            If Len(path) = 0 Then Exit Sub
            txtScanPath.Text = path
        End If
    End If
    response = HttpPost("/api/scan/start", MakeBody("type", scanType, "paths", path), 15000)
    If ApiOk(response) Then
        ShowToast "Scan", ApiMessage(response), "info"
        ShowPage "scan"
    Else
        ShowToast "Scan", ApiMessage(response), "error"
    End If
End Sub

Private Sub BrowseScanFolder()
    Dim path As String
    path = PickFolder("Select a folder to scan")
    If Len(path) > 0 Then txtScanPath.Text = path
End Sub

Private Sub PauseResumeScan()
    Dim response As String
    If InStr(1, LCase$(lblScanStatus.Caption), "paused") > 0 Then
        response = HttpPost("/api/scan/resume", "")
        If ApiOk(response) Then ShowToast "Scan", "Scan resumed", "success"
    Else
        response = HttpPost("/api/scan/pause", "")
        If ApiOk(response) Then ShowToast "Scan", "Scan paused", "warning"
    End If
    LoadStatus
End Sub

Private Sub StopScan()
    Dim response As String
    response = HttpPost("/api/scan/stop", "")
    If ApiOk(response) Then ShowToast "Scan", "Stopping scan...", "warning"
    LoadStatus
End Sub

Private Sub ToggleShield(ByVal index As Long, ByVal enabled As Boolean)
    Dim response As String
    response = HttpPost("/api/shields/toggle", _
                        MakeBody("name", ShieldKey(index), "enabled", IIf(enabled, "1", "0")), 15000)
    If ApiOk(response) Then
        ShowToast "Shield", ApiMessage(response), "success"
    Else
        ShowToast "Shield", ApiMessage(response), "error"
    End If
    LoadStatus
End Sub

Private Function Txt(ByVal value As String, ByVal width As Long) As String
    If Len(value) >= width Then
        Txt = Left$(value, width - 1) & " "
    Else
        Txt = value & Space$(width - Len(value))
    End If
End Function

Private Sub LoadRecent()
    Dim text As String
    Dim lines() As String
    Dim parts() As String
    Dim i As Long
    text = HttpGet("/api/detections.txt?limit=20", 3000)
    lstRecent.Clear
    lines = Split(Replace(text, vbCrLf, vbLf), vbLf)
    For i = 1 To UBound(lines)
        If Len(lines(i)) > 0 Then
            parts = Split(lines(i), vbTab)
            If UBound(parts) >= 4 Then
                lstRecent.AddItem Txt(parts(0), 18) & Txt(parts(1), 11) & _
                                  Txt(parts(3), 30) & parts(4)
            End If
        End If
    Next i
End Sub

Private Sub LoadScanResults()
    Dim text As String
    Dim lines() As String
    Dim parts() As String
    Dim i As Long
    text = HttpGet("/api/detections.txt?limit=200", 4000)
    lstScanResults.Clear
    lines = Split(Replace(text, vbCrLf, vbLf), vbLf)
    For i = 1 To UBound(lines)
        If Len(lines(i)) > 0 Then
            parts = Split(lines(i), vbTab)
            If UBound(parts) >= 4 Then
                lstScanResults.AddItem Txt(parts(0), 18) & Txt(parts(1), 11) & _
                                       Txt(parts(3), 34) & parts(4)
            End If
        End If
    Next i
End Sub

Private Sub LoadDetections()
    Dim text As String
    Dim lines() As String
    Dim parts() As String
    Dim i As Long
    Dim filter As String
    text = HttpGet("/api/detections.txt?limit=500", 4000)
    lstDetections.Clear
    filter = ""
    If cboLogFilter.ListIndex = 1 Then filter = "MALICIOUS"
    If cboLogFilter.ListIndex = 2 Then filter = "SUSPICIOUS"
    lines = Split(Replace(text, vbCrLf, vbLf), vbLf)
    For i = 1 To UBound(lines)
        If Len(lines(i)) > 0 Then
            parts = Split(lines(i), vbTab)
            If UBound(parts) >= 6 Then
                If Len(filter) = 0 Or parts(1) = filter Then
                    lstDetections.AddItem Txt(parts(0), 18) & Txt(parts(1), 11) & _
                                          Txt(parts(2), 6) & Txt(parts(3), 34) & _
                                          Txt(parts(5), 14) & parts(4)
                End If
            End If
        End If
    Next i
    lblLogsStatus.Caption = CStr(lstDetections.ListCount) & " entries"
End Sub

Private Sub LoadQuarantine()
    Dim text As String
    Dim lines() As String
    Dim parts() As String
    Dim i As Long
    text = HttpGet("/api/quarantine.txt", 4000)
    lstQuarantine.Clear
    ReDim mQuarantineIds(0 To 0)
    lines = Split(Replace(text, vbCrLf, vbLf), vbLf)
    For i = 1 To UBound(lines)
        If Len(lines(i)) > 0 Then
            parts = Split(lines(i), vbTab)
            If UBound(parts) >= 5 Then
                If lstQuarantine.ListCount > 0 Then ReDim Preserve mQuarantineIds(0 To lstQuarantine.ListCount)
                mQuarantineIds(lstQuarantine.ListCount) = SafeLong(parts(0), 0)
                lstQuarantine.AddItem Txt(parts(0), 6) & Txt(parts(1), 28) & _
                                      Txt(parts(2), 10) & Txt(parts(3), 20) & parts(4)
            End If
        End If
    Next i
    lblQuarantineStatus.Caption = CStr(lstQuarantine.ListCount) & " files in the vault"
End Sub

Private Sub LoadNetwork()
    Dim text As String
    Dim lines() As String
    Dim parts() As String
    Dim i As Long
    text = HttpGet("/api/network.txt?limit=300", 4000)
    lstNetwork.Clear
    ReDim mNetworkPids(0 To 0)
    lines = Split(Replace(text, vbCrLf, vbLf), vbLf)
    For i = 1 To UBound(lines)
        If Len(lines(i)) > 0 Then
            parts = Split(lines(i), vbTab)
            If UBound(parts) >= 5 Then
                If lstNetwork.ListCount > 0 Then ReDim Preserve mNetworkPids(0 To lstNetwork.ListCount)
                mNetworkPids(lstNetwork.ListCount) = SafeLong(parts(0), 0)
                lstNetwork.AddItem Txt(parts(0), 7) & Txt(parts(1), 24) & _
                                    Txt(parts(2), 26) & Txt(parts(3), 26) & _
                                    Txt(parts(4), 12) & parts(5)
            End If
        End If
    Next i
End Sub

Private Sub LoadJunk(Optional ByVal force As Boolean = False)
    Dim text As String
    Dim lines() As String
    Dim parts() As String
    Dim i As Long
    On Error Resume Next
    Screen.MousePointer = vbHourglass
    text = HttpGet("/api/tools/junk.txt?start=1" & _
                   IIf(force, "&force=1", ""), 3000)
    Screen.MousePointer = vbDefault
    lstJunk.Clear
    ReDim mJunkLabels(0 To 0)
    lines = Split(Replace(text, vbCrLf, vbLf), vbLf)
    For i = 1 To UBound(lines)
        If Len(lines(i)) > 0 Then
            parts = Split(lines(i), vbTab)
            If UBound(parts) >= 4 Then
                If lstJunk.ListCount > 0 Then ReDim Preserve mJunkLabels(0 To lstJunk.ListCount)
                mJunkLabels(lstJunk.ListCount) = parts(0)
                lstJunk.AddItem Txt(parts(0), 22) & Txt(parts(2), 8) & _
                                Txt(parts(3), 12) & parts(1)
            End If
        End If
    Next i
    If GetValue(text, "scanning") = "1" Then
        lblJunkStatus.Caption = "Scanning junk locations in the background..."
    ElseIf Len(GetValue(text, "error")) > 0 Then
        lblJunkStatus.Caption = "Junk scan failed: " & GetValue(text, "error")
    Else
        lblJunkStatus.Caption = "Select a category to clean, or clean all."
    End If
End Sub

Private Sub LoadSettings()
    Dim text As String
    text = HttpGet("/api/settings.txt", 4000)
    If Len(text) = 0 Then Exit Sub
    txtVtKey.Text = ""
    chkVt.Value = IIf(GetValue(text, "vt_enabled") = "1", 1, 0)
    If GetValue(text, "vt_key_set") = "1" Then
        lblSettingsStatus.Caption = "API key stored: " & GetValue(text, "vt_key_hint") & _
                                    " (leave blank to keep it)"
    Else
        lblSettingsStatus.Caption = "No VirusTotal API key configured."
    End If
    txtThreads.Text = GetValue(text, "threads")
    txtMaxMb.Text = GetValue(text, "max_mb")
    chkDeep.Value = IIf(GetValue(text, "deep") = "1", 1, 0)
    chkAutoQuarantine.Value = IIf(GetValue(text, "auto_quarantine") = "1", 1, 0)
    txtSigUrl.Text = GetValue(text, "signature_url")
    txtYaraUrl.Text = GetValue(text, "yara_url")
    chkUpdate.Value = IIf(GetValue(text, "update_enabled") = "1", 1, 0)
    txtUpdateHours.Text = GetValue(text, "update_hours")
    chkCloseTray.Value = IIf(GetValue(text, "close_to_tray") = "1", 1, 0)
    chkNotifications.Value = IIf(GetValue(text, "show_notifications") = "1", 1, 0)
    chkStartMin.Value = IIf(GetValue(text, "start_minimized") = "1", 1, 0)
    txtExclusions.Text = Replace(GetValue(text, "exclusions"), "|", vbCrLf)
End Sub

Private Sub LoadSchedules()
    Dim text As String
    Dim lines() As String
    Dim parts() As String
    Dim i As Long
    text = HttpGet("/api/schedules.txt", 4000)
    lstSchedules.Clear
    ReDim mScheduleIds(0 To 0)
    lines = Split(Replace(text, vbCrLf, vbLf), vbLf)
    For i = 1 To UBound(lines)
        If Len(lines(i)) > 0 Then
            parts = Split(lines(i), vbTab)
            If UBound(parts) >= 6 Then
                If lstSchedules.ListCount > 0 Then ReDim Preserve mScheduleIds(0 To lstSchedules.ListCount)
                mScheduleIds(lstSchedules.ListCount) = SafeLong(parts(0), 0)
                lstSchedules.AddItem Txt(parts(0), 5) & Txt(parts(1), 22) & _
                                     Txt(parts(2), 8) & Txt(parts(3), 10) & _
                                     Txt(parts(4), 8) & Txt(parts(6), 18) & parts(5)
            End If
        End If
    Next i
    lblSchedulesStatus.Caption = CStr(lstSchedules.ListCount) & " schedules"
End Sub

Private Sub LoadWhitelist()
    Dim text As String
    Dim lines() As String
    Dim parts() As String
    Dim i As Long
    text = HttpGet("/api/whitelist.txt", 4000)
    lstWhitelist.Clear
    ReDim mWhitelistIds(0 To 0)
    lines = Split(Replace(text, vbCrLf, vbLf), vbLf)
    For i = 1 To UBound(lines)
        If Len(lines(i)) > 0 Then
            parts = Split(lines(i), vbTab)
            If UBound(parts) >= 3 Then
                If lstWhitelist.ListCount > 0 Then ReDim Preserve mWhitelistIds(0 To lstWhitelist.ListCount)
                mWhitelistIds(lstWhitelist.ListCount) = SafeLong(parts(0), 0)
                lstWhitelist.AddItem Txt(parts(0), 6) & Txt(parts(1), 24) & parts(2)
            End If
        End If
    Next i
    lblWhitelistStatus.Caption = CStr(lstWhitelist.ListCount) & " entries"
End Sub

Private Sub PollEvents()
    Dim text As String
    Dim lines() As String
    Dim parts() As String
    Dim i As Long
    text = HttpGet("/api/events.txt?since=" & CStr(mLastEvent), 2000)
    If Len(text) = 0 Then Exit Sub
    lines = Split(Replace(text, vbCrLf, vbLf), vbLf)
    For i = 1 To UBound(lines)
        If Len(lines(i)) > 0 Then
            parts = Split(lines(i), vbTab)
            If UBound(parts) >= 8 Then
                mLastEvent = SafeLong(parts(0), mLastEvent)
                Select Case parts(1)
                    Case "startup_new"
                        HandleStartup parts(4), parts(5), parts(6), parts(7)
                    Case "usb_detected"
                        HandleUsb parts(8)
                    Case "ransomware_detected"
                        ShowCriticalAlert "Ransomware activity blocked", parts(3)
                    Case "detection"
                        ShowToast "Threat detected", parts(3), parts(2)
                        LoadScanResults
                    Case "hosts_modified", "network_blacklist", "error"
                        ShowToast "Protection alert", parts(3), parts(2)
                    Case "scan_finished"
                        ShowToast "Scan finished", parts(3), "info"
                        LoadStatus
                End Select
            End If
        End If
    Next i
End Sub

Private Sub HandleStartup(ByVal entryId As String, ByVal entryName As String, _
                          ByVal location As String, ByVal command As String)
    Dim dialog As frmAlert
    Dim response As String
    On Error Resume Next
    Set dialog = New frmAlert
    dialog.AskStartup entryId, entryName, location, command
    If dialog.Result = "allow" Or dialog.Result = "block" Then
        response = HttpPost("/api/startup/decision", _
                            MakeBody("id", entryId, "decision", dialog.Result), 15000)
        If ApiOk(response) Then
            ShowToast "Startup guard", ApiMessage(response), "success"
        Else
            ShowToast "Startup guard", ApiMessage(response), "error"
        End If
    End If
    Unload dialog
    Set dialog = Nothing
    LoadStatus
End Sub

Private Sub HandleUsb(ByVal mount As String)
    Dim response As String
    If Len(mount) = 0 Then Exit Sub
    If MsgBox("A removable drive was detected at:" & vbCrLf & vbCrLf & mount & _
              vbCrLf & vbCrLf & "Scan it for malware now?", _
              vbYesNo + vbQuestion, APP_NAME) = vbYes Then
        response = HttpPost("/api/usb/scan", MakeBody("mount", mount), 15000)
        ShowToast "USB guard", ApiMessage(response), IIf(ApiOk(response), "info", "error")
    End If
End Sub

Private Sub ScanUsb()
    Dim mount As String
    Dim response As String
    mount = PickFolder("Select the removable drive to scan")
    If Len(mount) = 0 Then Exit Sub
    response = HttpPost("/api/usb/scan", MakeBody("mount", mount), 15000)
    ShowToast "USB guard", ApiMessage(response), IIf(ApiOk(response), "info", "error")
End Sub

Private Sub KillNetworkProcess()
    Dim response As String
    If lstNetwork.ListIndex < 0 Then
        ShowToast "Network", "Select a connection first.", "warning"
        Exit Sub
    End If
    If lstNetwork.ListIndex > UBound(mNetworkPids) Then Exit Sub
    If MsgBox("Terminate process " & CStr(mNetworkPids(lstNetwork.ListIndex)) & "?", _
              vbYesNo + vbExclamation, APP_NAME) <> vbYes Then Exit Sub
    response = HttpPost("/api/network/kill", _
                        MakeBody("pid", CStr(mNetworkPids(lstNetwork.ListIndex))), 15000)
    ShowToast "Network", ApiMessage(response), IIf(ApiOk(response), "success", "error")
    LoadNetwork
End Sub

Private Sub RestoreQuarantine()
    Dim response As String
    If lstQuarantine.ListIndex < 0 Then
        ShowToast "Quarantine", "Select a file first.", "warning"
        Exit Sub
    End If
    If lstQuarantine.ListIndex > UBound(mQuarantineIds) Then Exit Sub
    If MsgBox("Restore this file? The hash is verified before writing it back.", _
              vbYesNo + vbQuestion, APP_NAME) <> vbYes Then Exit Sub
    response = HttpPost("/api/quarantine/restore", _
                        MakeBody("id", CStr(mQuarantineIds(lstQuarantine.ListIndex))), 30000)
    ShowToast "Quarantine", ApiMessage(response), IIf(ApiOk(response), "success", "error")
    LoadQuarantine
End Sub

Private Sub DeleteQuarantine()
    Dim response As String
    If lstQuarantine.ListIndex < 0 Then
        ShowToast "Quarantine", "Select a file first.", "warning"
        Exit Sub
    End If
    If lstQuarantine.ListIndex > UBound(mQuarantineIds) Then Exit Sub
    If MsgBox("Permanently delete this quarantined file?", _
              vbYesNo + vbExclamation, APP_NAME) <> vbYes Then Exit Sub
    response = HttpPost("/api/quarantine/delete", _
                        MakeBody("id", CStr(mQuarantineIds(lstQuarantine.ListIndex))), 30000)
    ShowToast "Quarantine", ApiMessage(response), IIf(ApiOk(response), "success", "error")
    LoadQuarantine
End Sub

Private Sub BrowseShredFile()
    Dim path As String
    path = PickFile("Select a file to shred", "")
    If Len(path) > 0 Then txtShredPath.Text = path
End Sub

Private Sub ShredFile()
    Dim response As String
    Dim passes As Long
    If Len(Trim$(txtShredPath.Text)) = 0 Then
        ShowToast "Shredder", "Choose a file first.", "warning"
        Exit Sub
    End If
    passes = SafeLong(cboPasses.Text, 3)
    If MsgBox("This permanently destroys the file. Continue?", _
              vbYesNo + vbExclamation, APP_NAME) <> vbYes Then Exit Sub
    Screen.MousePointer = vbHourglass
    response = HttpPost("/api/tools/shred", _
                        MakeBody("path", txtShredPath.Text, "passes", CStr(passes)), 120000)
    Screen.MousePointer = vbDefault
    ShowToast "Shredder", ApiMessage(response), IIf(ApiOk(response), "success", "error")
    If ApiOk(response) Then txtShredPath.Text = ""
End Sub

Private Sub ScanJunk()
    LoadJunk True
    ShowToast "Cleaner", "Junk scan started in the background.", "info"
End Sub

Private Sub CleanJunk(ByVal cleanAll As Boolean)
    Dim response As String
    Dim labels As String
    If Not cleanAll Then
        If lstJunk.ListIndex < 0 Then
            ShowToast "Cleaner", "Select a category first.", "warning"
            Exit Sub
        End If
        If lstJunk.ListIndex > UBound(mJunkLabels) Then Exit Sub
        labels = mJunkLabels(lstJunk.ListIndex)
    End If
    If MsgBox("Delete the selected junk files older than the safety threshold?", _
              vbYesNo + vbQuestion, APP_NAME) <> vbYes Then Exit Sub
    Screen.MousePointer = vbHourglass
    response = HttpPost("/api/tools/junk_clean", MakeBody("labels", labels), 120000)
    Screen.MousePointer = vbDefault
    ShowToast "Cleaner", ApiMessage(response), IIf(ApiOk(response), "success", "error")
    LoadJunk
End Sub

Private Sub SaveSettings()
    Dim body As String
    Dim response As String
    body = MakeBody( _
        "vt_key", Trim$(txtVtKey.Text), _
        "vt_enabled", IIf(chkVt.Value = 1, "1", "0"), _
        "threads", Trim$(txtThreads.Text), _
        "max_mb", Trim$(txtMaxMb.Text), _
        "deep", IIf(chkDeep.Value = 1, "1", "0"), _
        "auto_quarantine", IIf(chkAutoQuarantine.Value = 1, "1", "0"), _
        "signature_url", Trim$(txtSigUrl.Text), _
        "yara_url", Trim$(txtYaraUrl.Text), _
        "update_enabled", IIf(chkUpdate.Value = 1, "1", "0"), _
        "update_hours", Trim$(txtUpdateHours.Text), _
        "close_to_tray", IIf(chkCloseTray.Value = 1, "1", "0"), _
        "show_notifications", IIf(chkNotifications.Value = 1, "1", "0"), _
        "start_minimized", IIf(chkStartMin.Value = 1, "1", "0"), _
        "exclusions", Replace(txtExclusions.Text, vbCrLf, "|"))
    response = HttpPost("/api/settings/save", body, 20000)
    If ApiOk(response) Then
        ShowToast "Settings", ApiMessage(response), "success"
        Call SetCloseToTray(chkCloseTray.Value = 1)
        LoadSettings
    Else
        ShowToast "Settings", ApiMessage(response), "error"
    End If
End Sub

Private Sub TestVirusTotal()
    Dim response As String
    Screen.MousePointer = vbHourglass
    response = HttpPost("/api/virustotal/test", "", 45000)
    Screen.MousePointer = vbDefault
    ShowToast "VirusTotal", ApiMessage(response), IIf(ApiOk(response), "success", "error")
End Sub

Private Sub UpdateSignatures()
    Dim response As String
    Screen.MousePointer = vbHourglass
    response = HttpPost("/api/update/signatures", "", 120000)
    Screen.MousePointer = vbDefault
    ShowToast "Signatures", ApiMessage(response), IIf(ApiOk(response), "success", "error")
    LoadStatus
End Sub

Private Sub UpdateYara()
    Dim response As String
    Screen.MousePointer = vbHourglass
    response = HttpPost("/api/update/yara", "", 120000)
    Screen.MousePointer = vbDefault
    ShowToast "YARA", ApiMessage(response), IIf(ApiOk(response), "success", "error")
    LoadStatus
End Sub

Private Sub CheckAppUpdate()
    Dim response As String
    Dim latest As String
    Dim releaseUrl As String
    Screen.MousePointer = vbHourglass
    lblAppUpdateStatus.Caption = "Checking GitHub..."
    response = HttpGet("/api/app/update/check", 25000)
    Screen.MousePointer = vbDefault
    If Not ApiOk(response) Then
        lblAppUpdateStatus.Caption = ApiMessage(response)
        ShowToast "Application update", ApiMessage(response), "error"
        Exit Sub
    End If
    latest = GetValue(response, "latest")
    If GetValue(response, "available") = "1" Then
        releaseUrl = GetValue(response, "release_url")
        lblAppUpdateStatus.Caption = "Version " & latest & " is available."
        If MsgBox("An AV " & latest & " is available." & vbCrLf & vbCrLf & _
                  "Open the release page to download the installer?", _
                  vbQuestion + vbYesNo, "Application update") = vbYes Then
            If Not OpenUrl(releaseUrl) Then
                ShowToast "Application update", "Could not open the release page.", "error"
            End If
        End If
    Else
        lblAppUpdateStatus.Caption = "An AV is up to date."
        ShowToast "Application update", _
                  "An AV " & GetValue(response, "current") & " is up to date.", "success"
    End If
End Sub

Private Sub AddSchedule()
    Dim response As String
    Dim body As String
    Dim scanType As String
    Dim scanPath As String
    If Len(Trim$(txtScheduleName.Text)) = 0 Then
        ShowToast "Schedule", "Enter a schedule name.", "warning"
        Exit Sub
    End If
    scanType = LCase$(cboScheduleType.Text)
    If scanType = "custom" Then
        scanPath = Trim$(txtScanPath.Text)
        If Len(scanPath) = 0 Then scanPath = PickFolder("Select a folder for this scheduled scan")
        If Len(scanPath) = 0 Then
            ShowToast "Schedule", "Choose a folder for a custom schedule.", "warning"
            Exit Sub
        End If
    End If
    body = MakeBody( _
        "name", Trim$(txtScheduleName.Text), _
        "type", scanType, _
        "freq", LCase$(cboScheduleFreq.Text), _
        "time", Trim$(txtScheduleTime.Text), _
        "weekday", CStr(cboScheduleWeekday.ListIndex), _
        "paths", scanPath)
    response = HttpPost("/api/schedules/add", body, 15000)
    ShowToast "Schedule", ApiMessage(response), IIf(ApiOk(response), "success", "error")
    If ApiOk(response) Then txtScheduleName.Text = ""
    LoadSchedules
End Sub

Private Sub DeleteSchedule()
    Dim response As String
    If lstSchedules.ListIndex < 0 Then
        ShowToast "Schedule", "Select a schedule first.", "warning"
        Exit Sub
    End If
    If lstSchedules.ListIndex > UBound(mScheduleIds) Then Exit Sub
    response = HttpPost("/api/schedules/delete", _
                        MakeBody("id", CStr(mScheduleIds(lstSchedules.ListIndex))), 15000)
    ShowToast "Schedule", ApiMessage(response), IIf(ApiOk(response), "success", "error")
    LoadSchedules
End Sub

Private Sub RunSchedule()
    Dim response As String
    If lstSchedules.ListIndex < 0 Then
        ShowToast "Schedule", "Select a schedule first.", "warning"
        Exit Sub
    End If
    If lstSchedules.ListIndex > UBound(mScheduleIds) Then Exit Sub
    response = HttpPost("/api/schedules/run", _
                        MakeBody("id", CStr(mScheduleIds(lstSchedules.ListIndex))), 15000)
    ShowToast "Schedule", ApiMessage(response), IIf(ApiOk(response), "success", "error")
    If ApiOk(response) Then ShowPage "scan"
End Sub

Private Sub AddWhitelist()
    Dim path As String
    Dim response As String
    path = PickFile("Select a file to whitelist", "")
    If Len(path) = 0 Then Exit Sub
    response = HttpPost("/api/whitelist/add", MakeBody("path", path), 30000)
    ShowToast "Whitelist", ApiMessage(response), IIf(ApiOk(response), "success", "error")
    LoadWhitelist
End Sub

Private Sub RemoveWhitelist()
    Dim response As String
    If lstWhitelist.ListIndex < 0 Then
        ShowToast "Whitelist", "Select an entry first.", "warning"
        Exit Sub
    End If
    If lstWhitelist.ListIndex > UBound(mWhitelistIds) Then Exit Sub
    response = HttpPost("/api/whitelist/remove", _
                        MakeBody("id", CStr(mWhitelistIds(lstWhitelist.ListIndex))), 15000)
    ShowToast "Whitelist", ApiMessage(response), IIf(ApiOk(response), "success", "error")
    LoadWhitelist
End Sub
