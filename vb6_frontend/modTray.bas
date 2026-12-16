Attribute VB_Name = "modTray"
Option Explicit

Private Const NIM_ADD As Long = &H0&
Private Const NIM_MODIFY As Long = &H1&
Private Const NIM_DELETE As Long = &H2&
Private Const NIF_MESSAGE As Long = &H1&
Private Const NIF_ICON As Long = &H2&
Private Const NIF_TIP As Long = &H4&
Private Const NIF_INFO As Long = &H10&
Private Const NIIF_INFO As Long = &H1&
Private Const NIIF_WARNING As Long = &H2&
Private Const NIIF_ERROR As Long = &H3&
Private Const WM_LBUTTONDBLCLK As Long = &H203&
Private Const WM_RBUTTONUP As Long = &H205&
Private Const GWLP_WNDPROC As Long = -4&
Private Const MF_STRING As Long = &H0&
Private Const TPM_RETURNCMD As Long = &H100&
Private Const TPM_RIGHTBUTTON As Long = &H2&

Private Type NOTIFYICONDATA
    cbSize As Long
    hWnd As Long
    uID As Long
    uFlags As Long
    uCallbackMessage As Long
    hIcon As Long
    szTip As String * 128
    dwState As Long
    dwStateMask As Long
    szInfo As String * 256
    uTimeout As Long
    szInfoTitle As String * 64
    dwInfoFlags As Long
End Type

Private Type POINTAPI
    x As Long
    y As Long
End Type

Private Declare Function Shell_NotifyIconA Lib "shell32.dll" (ByVal dwMessage As Long, ByRef lpData As NOTIFYICONDATA) As Long
Private Declare Function LoadIconA Lib "user32" (ByVal hInstance As Long, ByVal lpIconName As Long) As Long
Private Declare Function SetWindowLongA Lib "user32" (ByVal hWnd As Long, ByVal nIndex As Long, ByVal dwNewLong As Long) As Long
Private Declare Function CallWindowProcA Lib "user32" (ByVal lpPrevWndFunc As Long, ByVal hWnd As Long, ByVal Msg As Long, ByVal wParam As Long, ByVal lParam As Long) As Long
Private Declare Function CreatePopupMenu Lib "user32" () As Long
Private Declare Function AppendMenuA Lib "user32" (ByVal hMenu As Long, ByVal wFlags As Long, ByVal uIDNewItem As Long, ByVal lpNewItem As String) As Long
Private Declare Function TrackPopupMenu Lib "user32" (ByVal hMenu As Long, ByVal wFlags As Long, ByVal x As Long, ByVal y As Long, ByVal nReserved As Long, ByVal hWnd As Long, ByRef lprc As Any) As Long
Private Declare Function DestroyMenu Lib "user32" (ByVal hMenu As Long) As Long
Private Declare Function SetForegroundWindow Lib "user32" (ByVal hWnd As Long) As Long
Private Declare Function GetCursorPos Lib "user32" (ByRef lpPoint As POINTAPI) As Long

Public TrayHwnd As Long
Public OldWndProc As Long

Public Sub TrayInit(ByVal hWnd As Long)
    Dim data As NOTIFYICONDATA
    TrayHwnd = hWnd
    With data
        .cbSize = Len(data)
        .hWnd = hWnd
        .uID = 1
        .uFlags = NIF_MESSAGE Or NIF_ICON Or NIF_TIP
        .uCallbackMessage = WM_TRAY
        .hIcon = LoadIconA(0, 32512)
        .szTip = APP_NAME & Chr$(0)
    End With
    Shell_NotifyIconA NIM_ADD, data
    OldWndProc = SetWindowLongA(hWnd, GWLP_WNDPROC, AddressOf TrayWndProc)
    gTrayEnabled = True
End Sub

Public Sub TrayRemove()
    Dim data As NOTIFYICONDATA
    If Not gTrayEnabled Then Exit Sub
    With data
        .cbSize = Len(data)
        .hWnd = TrayHwnd
        .uID = 1
    End With
    Shell_NotifyIconA NIM_DELETE, data
    If OldWndProc <> 0 Then
        SetWindowLongA TrayHwnd, GWLP_WNDPROC, OldWndProc
        OldWndProc = 0
    End If
    gTrayEnabled = False
End Sub

Public Sub TrayNotify(ByVal title As String, ByVal message As String, Optional ByVal level As String = "info")
    Dim data As NOTIFYICONDATA
    With data
        .cbSize = Len(data)
        .hWnd = TrayHwnd
        .uID = 1
        .uFlags = NIF_INFO
        .szInfoTitle = Left$(title, 60) & Chr$(0)
        .szInfo = Left$(message, 250) & Chr$(0)
        .uTimeout = 5000
        Select Case LCase$(level)
            Case "error", "critical"
                .dwInfoFlags = NIIF_ERROR
            Case "warning"
                .dwInfoFlags = NIIF_WARNING
            Case Else
                .dwInfoFlags = NIIF_INFO
        End Select
    End With
    Shell_NotifyIconA NIM_MODIFY, data
End Sub

Public Function TrayWndProc(ByVal hWnd As Long, ByVal uMsg As Long, ByVal wParam As Long, ByVal lParam As Long) As Long
    Dim code As Long
    If uMsg = WM_TRAY Then
        code = lParam And &HFFFF&
        Select Case code
            Case WM_LBUTTONDBLCLK
                frmMain.ShowFromTray
                TrayWndProc = 0
                Exit Function
            Case WM_RBUTTONUP
                ShowTrayMenu hWnd
                TrayWndProc = 0
                Exit Function
        End Select
    End If
    TrayWndProc = CallWindowProcA(OldWndProc, hWnd, uMsg, wParam, lParam)
End Function

Private Sub ShowTrayMenu(ByVal hWnd As Long)
    Dim menu As Long
    Dim command As Long
    Dim point As POINTAPI
    GetCursorPos point
    menu = CreatePopupMenu()
    AppendMenuA menu, MF_STRING, 1001, "Open dashboard"
    AppendMenuA menu, MF_STRING, 1002, "Quick scan"
    AppendMenuA menu, MF_STRING, 1003, "Toggle real-time protection"
    AppendMenuA menu, MF_STRING, 1004, "Exit"
    SetForegroundWindow hWnd
    command = TrackPopupMenu(menu, TPM_RETURNCMD Or TPM_RIGHTBUTTON, point.x, point.y, 0, hWnd, ByVal 0&)
    DestroyMenu menu
    If command <> 0 Then frmMain.TrayCommand command
End Sub
