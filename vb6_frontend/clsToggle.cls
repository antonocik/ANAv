VERSION 1.0 CLASS
BEGIN
  MultiUse = -1  'True
END
Attribute VB_Name = "clsToggle"
Attribute VB_GlobalNameSpace = False
Attribute VB_Creatable = False
Attribute VB_PredeclaredId = False
Attribute VB_Exposed = False
Option Explicit

Public WithEvents Chk As VB.CheckBox
Public Key As String

Private Sub Chk_Click()
    On Error Resume Next
    frmMain.DispatchToggle Key, Chk.Value
End Sub
