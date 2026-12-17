Attribute VB_Name = "modUi"
Option Explicit

Public Function AddFrame(ByVal parent As Object, ByVal name As String, _
                         ByVal x As Long, ByVal y As Long, ByVal width As Long, _
                         ByVal height As Long, Optional ByVal color As Long = COL_BG) As VB.Frame
    Dim control As VB.Frame
    Set control = parent.Controls.Add("VB.Frame", name)
    With control
        .Caption = ""
        .BorderStyle = 0
        .BackColor = color
        .Left = x
        .Top = y
        .Width = width
        .Height = height
        .Visible = True
    End With
    Set AddFrame = control
End Function

Public Function AddLabel(ByVal parent As Object, ByVal name As String, ByVal caption As String, _
                         ByVal x As Long, ByVal y As Long, ByVal width As Long, ByVal height As Long, _
                         Optional ByVal size As Single = 9, Optional ByVal bold As Boolean = False, _
                         Optional ByVal color As Long = COL_TEXT, _
                         Optional ByVal transparent As Boolean = True) As VB.Label
    Dim control As VB.Label
    Set control = parent.Controls.Add("VB.Label", name)
    With control
        .Caption = caption
        .Left = x
        .Top = y
        .Width = width
        .Height = height
        .Font.Name = "Segoe UI"
        .Font.Size = size
        .Font.Bold = bold
        .ForeColor = color
        If transparent Then
            .BackStyle = 0
        Else
            .BackStyle = 1
            .BackColor = COL_SURFACE
        End If
        .WordWrap = True
        .Visible = True
    End With
    Set AddLabel = control
End Function

Public Function AddButton(ByVal parent As Object, ByVal name As String, ByVal caption As String, _
                          ByVal x As Long, ByVal y As Long, ByVal width As Long, ByVal height As Long, _
                          Optional ByVal color As Long = COL_SURFACE_ALT, _
                          Optional ByVal textColor As Long = COL_TEXT, _
                          Optional ByVal bold As Boolean = False) As VB.CommandButton
    Dim control As VB.CommandButton
    Set control = parent.Controls.Add("VB.CommandButton", name)
    With control
        .Caption = caption
        .Left = x
        .Top = y
        .Width = width
        .Height = height
        .Style = 1
        .BackColor = color
        If color = COL_ACCENT Then
            .ForeColor = COL_SURFACE
        Else
            .ForeColor = textColor
        End If
        .Font.Name = "Segoe UI"
        .Font.Size = 9
        .Font.Bold = bold
        .Visible = True
    End With
    Set AddButton = control
End Function

Public Function AddCheck(ByVal parent As Object, ByVal name As String, ByVal caption As String, _
                         ByVal x As Long, ByVal y As Long, ByVal width As Long, ByVal height As Long, _
                         Optional ByVal checked As Boolean = False) As VB.CheckBox
    Dim control As VB.CheckBox
    Set control = parent.Controls.Add("VB.CheckBox", name)
    With control
        .Caption = caption
        .Left = x
        .Top = y
        .Width = width
        .Height = height
        .Style = 1
        .BackColor = COL_BG
        .ForeColor = COL_TEXT
        .Font.Name = "Segoe UI"
        .Font.Size = 9
        .Value = IIf(checked, 1, 0)
        .Visible = True
    End With
    Set AddCheck = control
End Function

Public Function AddOption(ByVal parent As Object, ByVal name As String, ByVal caption As String, _
                          ByVal x As Long, ByVal y As Long, ByVal width As Long, ByVal height As Long, _
                          Optional ByVal selected As Boolean = False) As VB.OptionButton
    Dim control As VB.OptionButton
    Set control = parent.Controls.Add("VB.OptionButton", name)
    With control
        .Caption = caption
        .Left = x
        .Top = y
        .Width = width
        .Height = height
        .Font.Name = "Segoe UI"
        .Font.Size = 9
        .ForeColor = COL_TEXT
        .Value = selected
        .Visible = True
    End With
    Set AddOption = control
End Function

Public Function AddText(ByVal parent As Object, ByVal name As String, ByVal x As Long, ByVal y As Long, _
                        ByVal width As Long, ByVal height As Long, _
                        Optional ByVal multiline As Boolean = False) As VB.TextBox
    Dim control As VB.TextBox
    Set control = parent.Controls.Add("VB.TextBox", name)
    With control
        .Left = x
        .Top = y
        .Width = width
        .Height = height
        .BackColor = COL_SURFACE_ALT
        .ForeColor = COL_TEXT
        .BorderStyle = 1
        .Font.Name = "Segoe UI"
        .Font.Size = 9
        .MultiLine = multiline
        .Visible = True
        If multiline Then .ScrollBars = 2
    End With
    Set AddText = control
End Function

Public Function AddList(ByVal parent As Object, ByVal name As String, ByVal x As Long, ByVal y As Long, _
                        ByVal width As Long, ByVal height As Long) As VB.ListBox
    Dim control As VB.ListBox
    Set control = parent.Controls.Add("VB.ListBox", name)
    With control
        .Left = x
        .Top = y
        .Width = width
        .Height = height
        .BackColor = COL_SURFACE
        .ForeColor = COL_TEXT
        .Font.Name = "Consolas"
        .Font.Size = 8
        .IntegralHeight = False
        .Visible = True
    End With
    Set AddList = control
End Function

Public Function AddCombo(ByVal parent As Object, ByVal name As String, ByVal x As Long, ByVal y As Long, _
                         ByVal width As Long) As VB.ComboBox
    Dim control As VB.ComboBox
    Set control = parent.Controls.Add("VB.ComboBox", name)
    With control
        .Left = x
        .Top = y
        .Width = width
        .Style = 2
        .BackColor = COL_SURFACE_ALT
        .ForeColor = COL_TEXT
        .Font.Name = "Segoe UI"
        .Font.Size = 9
        .Visible = True
    End With
    Set AddCombo = control
End Function

Public Function AddProgress(ByVal parent As Object, ByVal name As String, _
                            ByVal x As Long, ByVal y As Long, ByVal width As Long, _
                            ByVal height As Long) As VB.PictureBox
    Dim box As VB.PictureBox
    Dim fill As VB.Label
    Set box = parent.Controls.Add("VB.PictureBox", name)
    With box
        .Left = x
        .Top = y
        .Width = width
        .Height = height
        .BackColor = COL_SURFACE_ALT
        .BorderStyle = 1
        .Appearance = 0
        .Visible = True
    End With
    Set fill = box.Controls.Add("VB.Label", name & "Fill")
    With fill
        .Caption = ""
        .Left = 0
        .Top = 0
        .Width = 0
        .Height = box.ScaleHeight
        .BackColor = COL_ACCENT
        .BackStyle = 1
        .Visible = True
    End With
    Set AddProgress = box
End Function

Public Sub SetProgress(ByVal box As VB.PictureBox, ByVal percent As Double)
    Dim fill As VB.Label
    Dim value As Long
    On Error Resume Next
    If box Is Nothing Then Exit Sub
    If box.Controls.Count = 0 Then Exit Sub
    Set fill = box.Controls(0)
    If percent < 0 Then percent = 0
    If percent > 100 Then percent = 100
    value = Int(box.ScaleWidth * percent / 100#)
    fill.Width = value
End Sub
