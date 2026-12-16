Attribute VB_Name = "modConfig"
Option Explicit

' Resolves the Python engine location and VB6-side configuration.

Public Function EngineScript() As String
    Dim candidate As String
    candidate = GetIni("engine", "script", "")
    If Len(candidate) > 0 Then
        If FileExists(candidate) Then
            EngineScript = candidate
            Exit Function
        End If
    End If
    candidate = App.Path & "\..\bridge_server.py"
    If FileExists(candidate) Then
        EngineScript = candidate
        Exit Function
    End If
    candidate = App.Path & "\bridge_server.py"
    If FileExists(candidate) Then
        EngineScript = candidate
        Exit Function
    End If
    candidate = App.Path & "\engine\bridge_server.py"
    If FileExists(candidate) Then
        EngineScript = candidate
        Exit Function
    End If
End Function

Public Function EngineDir() As String
    Dim script As String
    script = EngineScript()
    If Len(script) > 0 Then EngineDir = ParentFolder(script)
End Function

Public Function PythonExe() As String
    Dim configured As String
    configured = GetIni("engine", "python", "")
    If Len(configured) > 0 Then
        PythonExe = configured
    Else
        PythonExe = "pythonw.exe"
    End If
End Function

Public Function BridgePort() As String
    Dim value As String
    value = GetIni("engine", "port", "8765")
    If Len(value) = 0 Then value = "8765"
    BridgePort = value
End Function

Public Function StartMinimized() As Boolean
    StartMinimized = (GetIni("ui", "start_minimized", "0") = "1")
End Function

Public Sub WriteDefaultConfig()
    On Error Resume Next
    If Not FileExists(IniFilePath) Then
        SetIni "engine", "python", "pythonw.exe"
        SetIni "engine", "script", ""
        SetIni "engine", "port", "8765"
        SetIni "ui", "start_minimized", "0"
        SetIni "ui", "close_to_tray", "1"
    End If
End Sub

Public Function CloseToTray() As Boolean
    CloseToTray = (GetIni("ui", "close_to_tray", "1") = "1")
End Function

Public Sub SetCloseToTray(ByVal value As Boolean)
    SetIni "ui", "close_to_tray", IIf(value, "1", "0")
End Sub
