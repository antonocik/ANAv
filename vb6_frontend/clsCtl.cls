VERSION 1.0 CLASS
BEGIN
  MultiUse = -1  'True
END
Attribute VB_Name = "clsCtl"
Attribute VB_GlobalNameSpace = False
Attribute VB_Creatable = False
Attribute VB_PredeclaredId = False
Attribute VB_Exposed = False
Option Explicit

Public WithEvents Btn As VB.CommandButton
Public Key As String

Private Sub Btn_Click()
    On Error Resume Next
    frmMain.DispatchButton Key
End Sub
