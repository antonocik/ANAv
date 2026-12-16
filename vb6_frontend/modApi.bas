Attribute VB_Name = "modApi"
Option Explicit

Private Declare Function WideCharToMultiByte Lib "kernel32" _
    (ByVal CodePage As Long, ByVal dwFlags As Long, ByVal lpWideCharStr As Long, _
     ByVal cchWideChar As Long, ByRef lpMultiByteStr As Any, ByVal cbMultiByte As Long, _
     ByVal lpDefaultChar As Long, ByVal lpUsedDefaultChar As Long) As Long

Public ApiBase As String
Public ApiToken As String
Public LastApiError As String

Public Function NewHttp() As Object
    On Error Resume Next
    Set NewHttp = CreateObject("MSXML2.XMLHTTP.6.0")
    If NewHttp Is Nothing Then Set NewHttp = CreateObject("MSXML2.XMLHTTP")
    If NewHttp Is Nothing Then Set NewHttp = CreateObject("Microsoft.XMLHTTP")
End Function

Public Function HttpGet(ByVal path As String, Optional ByVal timeoutMs As Long = 8000) As String
    Dim http As Object
    On Error GoTo failed
    Set http = NewHttp()
    If http Is Nothing Then
        LastApiError = "MSXML is not available"
        Exit Function
    End If
    http.Open "GET", ApiBase & path, False
    http.setRequestHeader "X-AV-Token", ApiToken
    http.setTimeouts 2000, 3000, timeoutMs, timeoutMs
    http.Send
    If http.Status = 200 Then
        HttpGet = http.responseText
    Else
        LastApiError = "HTTP " & http.Status
    End If
    Exit Function
failed:
    LastApiError = Err.Description
End Function

Public Function HttpPost(ByVal path As String, ByVal body As String, Optional ByVal timeoutMs As Long = 15000) As String
    Dim http As Object
    On Error GoTo failed
    Set http = NewHttp()
    If http Is Nothing Then
        LastApiError = "MSXML is not available"
        Exit Function
    End If
    http.Open "POST", ApiBase & path, False
    http.setRequestHeader "X-AV-Token", ApiToken
    http.setRequestHeader "Content-Type", "application/x-www-form-urlencoded"
    http.setTimeouts 2000, 3000, timeoutMs, timeoutMs
    http.Send body
    If http.Status = 200 Then
        HttpPost = http.responseText
    Else
        LastApiError = "HTTP " & http.Status
    End If
    Exit Function
failed:
    LastApiError = Err.Description
End Function

Public Function UrlEncode(ByVal value As String) As String
    Dim bytes() As Byte
    Dim i As Long
    Dim code As Long
    Dim result As String
    If Len(value) = 0 Then Exit Function
    bytes = Utf8Bytes(value)
    For i = LBound(bytes) To UBound(bytes)
        code = bytes(i)
        Select Case code
            Case 48 To 57, 65 To 90, 97 To 122, 45, 46, 95, 126
                result = result & Chr$(code)
            Case Else
                result = result & "%" & Right$("0" & Hex$(code), 2)
        End Select
    Next i
    UrlEncode = result
End Function

Private Function Utf8Bytes(ByVal value As String) As Byte()
    Dim length As Long
    Dim buffer() As Byte
    length = WideCharToMultiByte(65001, 0, StrPtr(value), -1, ByVal 0&, 0, 0, 0)
    If length <= 1 Then
        ReDim buffer(0 To 0)
        Utf8Bytes = buffer
        Exit Function
    End If
    ReDim buffer(0 To length - 2)
    WideCharToMultiByte 65001, 0, StrPtr(value), -1, buffer(0), length, 0, 0
    Utf8Bytes = buffer
End Function

Public Function MakeBody(ParamArray pairs() As Variant) As String
    Dim i As Long
    Dim result As String
    For i = LBound(pairs) To UBound(pairs) Step 2
        If i + 1 <= UBound(pairs) Then
            If Len(result) > 0 Then result = result & "&"
            result = result & UrlEncode(CStr(pairs(i))) & "=" & UrlEncode(CStr(pairs(i + 1)))
        End If
    Next i
    MakeBody = result
End Function

Public Function GetValue(ByVal text As String, ByVal key As String) As String
    Dim lines() As String
    Dim i As Long
    Dim position As Long
    Dim line As String
    If Len(text) = 0 Then Exit Function
    lines = Split(Replace(text, vbCrLf, vbLf), vbLf)
    For i = LBound(lines) To UBound(lines)
        line = lines(i)
        position = InStr(1, line, "=")
        If position > 0 Then
            If Left$(line, position - 1) = key Then
                GetValue = Mid$(line, position + 1)
                Exit Function
            End If
        End If
    Next i
End Function

Public Function ApiOk(ByVal text As String) As Boolean
    ApiOk = (GetValue(text, "ok") = "1")
End Function

Public Function ApiMessage(ByVal text As String) As String
    Dim message As String
    message = GetValue(text, "message")
    If Len(message) = 0 Then message = LastApiError
    ApiMessage = message
End Function

Public Function ApiGetValue(ByVal path As String, ByVal key As String) As String
    ApiGetValue = GetValue(HttpGet(path), key)
End Function
