Attribute VB_Name = "modProcess"
Option Explicit

Private Declare Function GetCurrentProcessId Lib "kernel32" () As Long

Public LastEngineError As String

Public Function StartEngine() As Boolean
    Dim script As String
    Dim python As String
    Dim port As String
    Dim token As String
    Dim command As String
    Dim shell As Object
    Dim folder As String
    On Error GoTo failed
    script = EngineScript()
    If Len(script) = 0 Then
        LastEngineError = "bridge_server.py was not found. Put it next to the VB6 project or set [engine] script in vb6_config.ini."
        Exit Function
    End If
    python = PythonExe()
    port = BridgePort()
    token = NewGuid()
    ApiBase = "http://127.0.0.1:" & port
    ApiToken = token
    folder = ParentFolder(script)
    command = QuoteArg(python) & " " & QuoteArg(script) & " --port " & port & _
              " --token " & QuoteArg(token) & " --parent-pid " & CStr(GetCurrentProcessId())
    Set shell = CreateObject("WScript.Shell")
    If shell Is Nothing Then
        LastEngineError = "WScript.Shell is not available"
        Exit Function
    End If
    If Len(folder) > 0 Then shell.CurrentDirectory = folder
    shell.Run command, 0, False
    gEngineStarted = True
    StartEngine = True
    Exit Function
failed:
    LastEngineError = Err.Description
End Function

Public Function PingEngine() As Boolean
    Dim response As String
    response = HttpGet("/api/ping.txt", 1200)
    PingEngine = ApiOk(response)
End Function

Public Sub StopEngine()
    On Error Resume Next
    If gEngineStarted Then
        HttpPost "/api/shutdown", "", 3000
    End If
    gEngineStarted = False
End Sub

Public Function NewGuid() As String
    Dim value As String
    On Error Resume Next
    value = CreateObject("Scriptlet.TypeLib").Guid
    If Len(value) = 0 Then
        Randomize Timer
        value = Hex$(CLng(Rnd() * 2147483000#)) & "-" & _
                Hex$(CLng(Rnd() * 2147483000#)) & "-" & _
                Hex$(CLng(Rnd() * 2147483000#))
    End If
    value = Replace(value, "{", "")
    value = Replace(value, "}", "")
    value = Replace(value, Chr$(0), "")
    NewGuid = Trim$(value)
End Function
