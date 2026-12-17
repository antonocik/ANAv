Attribute VB_Name = "modBrowse"
Option Explicit

Private Const OFN_READONLY As Long = &H1&
Private Const OFN_OVERWRITEPROMPT As Long = &H2&
Private Const OFN_NOCHANGEDIR As Long = &H8&
Private Const OFN_PATHMUSTEXIST As Long = &H800&
Private Const OFN_FILEMUSTEXIST As Long = &H1000&
Private Const OFN_EXPLORER As Long = &H80000

Private Type OPENFILENAME
    lStructSize As Long
    hwndOwner As Long
    hInstance As Long
    lpstrFilter As String
    lpstrCustomFilter As String
    nMaxCustFilter As Long
    nFilterIndex As Long
    lpstrFile As String
    nMaxFile As Long
    lpstrFileTitle As String
    nMaxFileTitle As Long
    lpstrInitialDir As String
    lpstrTitle As String
    Flags As Long
    nFileOffset As Integer
    nFileExtension As Integer
    lpstrDefExt As String
    lCustData As Long
    lpfnHook As Long
    lpTemplateName As String
End Type

Private Declare Function GetOpenFileNameA Lib "comdlg32.dll" (ByRef lpOpenFileName As OPENFILENAME) As Long
Private Declare Function ShellExecuteA Lib "shell32.dll" (ByVal hwnd As Long, _
    ByVal lpOperation As String, ByVal lpFile As String, ByVal lpParameters As String, _
    ByVal lpDirectory As String, ByVal nShowCmd As Long) As Long

Public Function PickFile(ByVal title As String, ByVal initialDir As String) As String
    Dim dialog As OPENFILENAME
    Dim fileName As String
    Dim filter As String
    Dim position As Long
    fileName = String$(260, 0)
    filter = "All files (*.*)" & Chr$(0) & "*.*" & Chr$(0) & Chr$(0)
    With dialog
        .lStructSize = Len(dialog)
        .hwndOwner = frmMain.hWnd
        .lpstrFilter = filter
        .nFilterIndex = 1
        .lpstrFile = fileName
        .nMaxFile = Len(fileName)
        .lpstrInitialDir = initialDir
        .lpstrTitle = title
        .Flags = OFN_EXPLORER Or OFN_FILEMUSTEXIST Or OFN_PATHMUSTEXIST Or OFN_NOCHANGEDIR
    End With
    If GetOpenFileNameA(dialog) <> 0 Then
        position = InStr(1, dialog.lpstrFile, Chr$(0))
        If position = 0 Then position = Len(dialog.lpstrFile) + 1
        PickFile = Left$(dialog.lpstrFile, position - 1)
    End If
End Function

Public Function OpenUrl(ByVal url As String) As Boolean
    On Error Resume Next
    If Len(url) = 0 Then Exit Function
    OpenUrl = (ShellExecuteA(frmMain.hWnd, "open", url, vbNullString, vbNullString, 1) > 32)
End Function

Public Function PickFolder(ByVal title As String) As String
    Dim shell As Object
    Dim folder As Object
    On Error Resume Next
    Set shell = CreateObject("Shell.Application")
    If shell Is Nothing Then Exit Function
    Set folder = shell.BrowseForFolder(frmMain.hWnd, title, 0)
    If Not folder Is Nothing Then PickFolder = folder.Self.Path
End Function
