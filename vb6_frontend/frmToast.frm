VERSION 5.00
Begin VB.Form frmToast 
   BorderStyle     =   0  'None
   Caption         =   "Notification"
   ClientHeight    =   1200
   ClientLeft      =   0
   ClientTop       =   0
   ClientWidth     =   5400
   LinkTopic       =   "Form1"
   MaxButton       =   0   'False
   MinButton       =   0   'False
   ScaleHeight     =   1200
   ScaleWidth      =   5400
   ShowInTaskbar   =   0   'False
   StartUpPosition =   3  'Windows Default
   Begin VB.Timer tmrClose 
      Interval        =   6000
      Left            =   120
      Top             =   120
   End
   Begin VB.Shape shpBar 
      BackColor       =   &H00F6823B&
      BackStyle       =   1  'Opaque
      BorderStyle     =   0  'Transparent
      Height          =   1200
      Left            =   0
      Top             =   0
      Width           =   60
   End
   Begin VB.Label lblTitle 
      BackStyle       =   0  'Transparent
      Caption         =   "Title"
      ForeColor       =   &H00F3EDE6&
      Height          =   300
      Left            =   240
      Top             =   120
      Width           =   4920
   End
   Begin VB.Label lblMessage 
      BackStyle       =   0  'Transparent
      Caption         =   "Message"
      ForeColor       =   &H00A8988A&
      Height          =   600
      Left            =   240
      Top             =   480
      Width           =   4920
      WordWrap        =   -1  'True
   End
End
Attribute VB_Name = "frmToast"
Attribute VB_GlobalNameSpace = False
Attribute VB_Creatable = False
Attribute VB_PredeclaredId = True
Attribute VB_Exposed = False
Option Explicit

Private Sub Form_Load()
    Me.BackColor = COL_SURFACE
    lblTitle.Font.Name = "Segoe UI"
    lblTitle.Font.Size = 11
    lblTitle.Font.Bold = True
    lblMessage.Font.Name = "Segoe UI"
    lblMessage.Font.Size = 9
End Sub

Public Sub ShowToast(ByVal title As String, ByVal message As String, ByVal level As String)
    lblTitle.Caption = title
    lblMessage.Caption = message
    Me.BackColor = COL_SURFACE
    Select Case LCase$(level)
        Case "success"
            shpBar.BackColor = COL_GREEN
        Case "warning"
            shpBar.BackColor = COL_AMBER
        Case "error", "critical"
            shpBar.BackColor = COL_RED
        Case Else
            shpBar.BackColor = COL_ACCENT
    End Select
    Me.Show vbModeless
    Me.Move Screen.Width - Me.Width - 300, Screen.Height - Me.Height - 900
    tmrClose.Interval = 6500
End Sub

Private Sub Form_Click()
    Unload Me
End Sub

Private Sub lblMessage_Click()
    Unload Me
End Sub

Private Sub lblTitle_Click()
    Unload Me
End Sub

Private Sub tmrClose_Timer()
    Unload Me
End Sub
