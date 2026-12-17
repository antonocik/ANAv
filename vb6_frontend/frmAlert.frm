VERSION 5.00
Begin VB.Form frmAlert 
   BorderStyle     =   3  'Fixed Dialog
   Caption         =   "An AV"
   ClientHeight    =   3600
   ClientLeft      =   45
   ClientTop       =   330
   ClientWidth     =   7200
   LinkTopic       =   "Form1"
   MaxButton       =   0   'False
   MinButton       =   0   'False
   ScaleHeight     =   3600
   ScaleWidth      =   7200
   ShowInTaskbar   =   0   'False
   StartUpPosition =   2  'CenterScreen
   Begin VB.CommandButton cmdAllow 
      Caption         =   "Allow"
      Height          =   420
      Left            =   4560
      TabIndex        =   0
      Top             =   2940
      Width           =   1140
   End
   Begin VB.CommandButton cmdBlock 
      Caption         =   "Block"
      Height          =   420
      Left            =   3300
      TabIndex        =   1
      Top             =   2940
      Width           =   1140
   End
   Begin VB.CommandButton cmdOK 
      Caption         =   "OK"
      Height          =   420
      Left            =   5760
      TabIndex        =   2
      Top             =   2940
      Width           =   1140
   End
   Begin VB.Label lblTitle 
      BackStyle       =   0  'Transparent
      Caption         =   "Alert"
      ForeColor       =   &H00473A0B&
      Height          =   420
      Left            =   300
      Top             =   240
      Width           =   6600
   End
   Begin VB.Label lblBody 
      BackStyle       =   0  'Transparent
      Caption         =   "Details"
      ForeColor       =   &H0094875B&
      Height          =   2100
      Left            =   300
      Top             =   720
      Width           =   6600
      WordWrap        =   -1  'True
   End
End
Attribute VB_Name = "frmAlert"
Attribute VB_GlobalNameSpace = False
Attribute VB_Creatable = False
Attribute VB_PredeclaredId = True
Attribute VB_Exposed = False
Option Explicit

Public Result As String

Private Sub Form_Load()
    Me.BackColor = COL_BG
    lblTitle.Font.Name = "Segoe UI"
    lblTitle.Font.Size = 14
    lblTitle.Font.Bold = True
    lblBody.Font.Name = "Segoe UI"
    lblBody.Font.Size = 9
    cmdAllow.Font.Name = "Segoe UI"
    cmdBlock.Font.Name = "Segoe UI"
    cmdOK.Font.Name = "Segoe UI"
    cmdAllow.Style = 1
    cmdAllow.BackColor = COL_GREEN
    cmdAllow.ForeColor = COL_SURFACE
    cmdBlock.Style = 1
    cmdBlock.BackColor = COL_RED
    cmdBlock.ForeColor = COL_SURFACE
    cmdOK.Style = 1
    cmdOK.BackColor = COL_SURFACE_ALT
    cmdOK.ForeColor = COL_TEXT
End Sub

Public Sub AskStartup(ByVal entryId As String, ByVal name As String, _
                      ByVal location As String, ByVal command As String)
    Me.Caption = "Startup entry approval"
    lblTitle.Caption = "Startup persistence detected"
    lblBody.Caption = "A program wants to start automatically with Windows." & vbCrLf & vbCrLf & _
                      "Name: " & name & vbCrLf & _
                      "Location: " & location & vbCrLf & _
                      "Command: " & command & vbCrLf & vbCrLf & _
                      "Allow it only if you recognise the program. Blocking removes the " & _
                      "registry value or moves the startup file to quarantine."
    cmdAllow.Visible = True
    cmdBlock.Visible = True
    cmdOK.Visible = False
    Result = ""
    Me.Show vbModal
End Sub

Public Sub ShowCritical(ByVal title As String, ByVal message As String)
    Me.Caption = title
    lblTitle.Caption = title
    lblBody.Caption = message
    cmdAllow.Visible = False
    cmdBlock.Visible = False
    cmdOK.Visible = True
    Result = "ok"
    Me.Show vbModal
End Sub

Private Sub cmdAllow_Click()
    Result = "allow"
    Me.Hide
End Sub

Private Sub cmdBlock_Click()
    Result = "block"
    Me.Hide
End Sub

Private Sub cmdOK_Click()
    Result = "ok"
    Me.Hide
End Sub

Private Sub Form_QueryUnload(Cancel As Integer, UnloadMode As Integer)
    If Len(Result) = 0 Then Result = "cancel"
End Sub
