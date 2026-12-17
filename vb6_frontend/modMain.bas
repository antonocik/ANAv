Attribute VB_Name = "modMain"
Option Explicit

Private Declare Function GetPrivateProfileStringA Lib "kernel32" _
    (ByVal lpAppName As String, ByVal lpKeyName As String, ByVal lpDefault As String, _
     ByVal lpReturnedString As String, ByVal nSize As Long, ByVal lpFileName As String) As Long

Private Declare Function WritePrivateProfileStringA Lib "kernel32" _
    (ByVal lpAppName As String, ByVal lpKeyName As String, ByVal lpString As String, _
     ByVal lpFileName As String) As Long

' An AV - VB6 front-end constants and shared helpers

Public Const APP_NAME As String = "An AV"
Public Const APP_VERSION As String = "1.0.6.1"

' Colors are VB6 BGR longs
Public Const COL_BG As Long = &HFAF6DD&
Public Const COL_SURFACE As Long = &HFFFEFA&
Public Const COL_SURFACE_ALT As Long = &HFCF8E6&
Public Const COL_BORDER As Long = &HE8DEA9&
Public Const COL_ACCENT As Long = &HB29108&
Public Const COL_ACCENT_HOVER As Long = &H90740E&
Public Const COL_TEXT As Long = &H473A0B&
Public Const COL_MUTED As Long = &H94875B&
Public Const COL_GREEN As Long = &H7A9F0E&
Public Const COL_AMBER As Long = &H1A82C9&
Public Const COL_RED As Long = &H644CDC&
Public Const COL_PURPLE As Long = &HC8636D&

Public Const WM_USER As Long = &H400&
Public Const WM_TRAY As Long = &H401&

Public gExiting As Boolean
Public gEngineReady As Boolean
Public gEngineStarted As Boolean
Public gLastEvent As Long
Public gSyncToggles As Boolean
Public gCurrentPage As String
Public gStartupAttempts As Long
Public gTrayEnabled As Boolean

Public Function FileExists(ByVal path As String) As Boolean
    On Error Resume Next
    If Len(path) = 0 Then Exit Function
    FileExists = (Len(Dir$(path, vbNormal Or vbHidden Or vbSystem)) > 0)
End Function

Public Function FolderExists(ByVal path As String) As Boolean
    On Error Resume Next
    FolderExists = (Len(Dir$(path, vbDirectory)) > 0)
End Function

Public Function EnsureFolder(ByVal folder As String) As Boolean
    Dim parts() As String
    Dim i As Long
    Dim current As String
    On Error Resume Next
    folder = Replace(folder, "/", "\")
    parts = Split(folder, "\")
    If InStr(folder, ":") > 0 Then
        current = parts(0) & "\"
        i = 1
    ElseIf Left$(folder, 2) = "\\" Then
        current = "\\" & parts(2) & "\" & parts(3)
        i = 4
    Else
        current = ""
        i = 0
    End If
    For i = i To UBound(parts)
        If Len(parts(i)) > 0 Then
            If Len(current) > 0 And Right$(current, 1) <> "\" Then current = current & "\"
            current = current & parts(i)
            If Dir$(current, vbDirectory) = "" Then MkDir current
        End If
    Next i
    EnsureFolder = (Dir$(folder, vbDirectory) <> "")
End Function

Public Function ParentFolder(ByVal path As String) As String
    Dim fso As Object
    On Error Resume Next
    Set fso = CreateObject("Scripting.FileSystemObject")
    If Not fso Is Nothing Then ParentFolder = fso.GetParentFolderName(path)
End Function

Public Function FormatBytes(ByVal value As Double) As String
    Dim units As Variant
    Dim index As Long
    units = Array("B", "KB", "MB", "GB", "TB")
    index = 0
    Do While value >= 1024 And index < UBound(units)
        value = value / 1024
        index = index + 1
    Loop
    If index = 0 Then
        FormatBytes = Format$(value, "0") & " B"
    Else
        FormatBytes = Format$(value, "0.0") & " " & units(index)
    End If
End Function

Public Function SafeLong(ByVal value As Variant, ByVal fallback As Long) As Long
    SafeLong = fallback
    On Error Resume Next
    If IsNumeric(value) Then SafeLong = CLng(value)
End Function

Public Function BoolInt(ByVal value As Boolean) As Long
    If value Then BoolInt = 1 Else BoolInt = 0
End Function

Public Function QuoteArg(ByVal value As String) As String
    Dim q As String
    q = Chr$(34)
    QuoteArg = q & Replace(value, q, q & q) & q
End Function

Public Sub ShowError(ByVal message As String)
    MsgBox message, vbExclamation, APP_NAME
End Sub

Public Sub ShowInfo(ByVal message As String)
    MsgBox message, vbInformation, APP_NAME
End Sub

Public Function IniFilePath() As String
    IniFilePath = App.Path & "\vb6_config.ini"
End Function

Public Function GetIni(ByVal section As String, ByVal key As String, ByVal defaultValue As String) As String
    Dim buffer As String
    Dim position As Long
    On Error Resume Next
    buffer = String$(2048, 0)
    GetPrivateProfileStringA section, key, defaultValue, buffer, Len(buffer), IniFilePath
    position = InStr(1, buffer, Chr$(0))
    If position = 0 Then position = Len(buffer) + 1
    GetIni = Left$(buffer, position - 1)
End Function

Public Sub SetIni(ByVal section As String, ByVal key As String, ByVal value As String)
    On Error Resume Next
    WritePrivateProfileStringA section, key, value, IniFilePath
End Sub
