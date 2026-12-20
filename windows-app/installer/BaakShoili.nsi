; Baak SHOILI for Windows - installer (NSIS 3, built on Linux by ../build.sh: makensis).
; Per-user install, no administrator rights: %LOCALAPPDATA%\Programs\Baak SHOILI
;   BaakSHOILI-Setup.exe              normal install (wizard)
;   BaakSHOILI-Setup.exe /S           silent install
;   BaakSHOILI-Setup.exe /S /UPDATE   self-update started by the app: closes it, installs, starts it again
; build.sh passes VERSION, SRC (folder with the built app) and OUTFILE.

Unicode true
SetCompressor /SOLID lzma
RequestExecutionLevel user
ManifestDPIAware true

!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "LogicLib.nsh"
!include "WinVer.nsh"

!define APPNAME "Baak SHOILI"
!define EXE "BaakSHOILI.exe"
!define UNKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\BaakSHOILI"
!ifndef VERSION
  !define VERSION "1.0.0"
!endif
!ifndef SRC
  !define SRC "..\bin\Release\net48"
!endif
!ifndef OUTFILE
  !define OUTFILE "BaakSHOILI-Setup.exe"
!endif

Name "${APPNAME}"
OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\Programs\${APPNAME}"
InstallDirRegKey HKCU "${UNKEY}" "InstallLocation"
BrandingText "${APPNAME} ${VERSION} - BUSINESS ADVANCED AUTOMATION KEYHOLDERS (BAAK)"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${APPNAME}"
VIAddVersionKey "FileDescription" "${APPNAME} installer"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "CompanyName" "BAAK"
VIAddVersionKey "LegalCopyright" "BAAK"

!define MUI_ICON "..\res\baakshoili.ico"
!define MUI_UNICON "..\res\baakshoili.ico"
!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TITLE "Baak SHOILI for Windows ${VERSION}"
!define MUI_WELCOMEPAGE_TEXT "System Hardening, Orchestration, Inventory & Lifecycle Integration.$\r$\n$\r$\nThis installs the Baak SHOILI desktop app for your Windows user (no administrator rights needed). It shows your portal, keeps running next to the clock and shows the portal's notifications as Windows notifications.$\r$\n$\r$\nThe app updates itself from your portal."
!define MUI_FINISHPAGE_RUN "$INSTDIR\${EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "Start Baak SHOILI"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Var Update

Function .onInit
  ${IfNot} ${AtLeastWin10}
    MessageBox MB_ICONSTOP "Baak SHOILI needs Windows 10 or 11." /SD IDOK
    Abort
  ${EndIf}
  ${GetParameters} $0
  ClearErrors
  ${GetOptions} $0 "/UPDATE" $1
  ${IfNot} ${Errors}
    StrCpy $Update "1"
  ${EndIf}
FunctionEnd

; closes a running copy (it ends when asked over its pipe) and waits until the exe is free
!macro CloseApp
  ${If} ${FileExists} "$INSTDIR\${EXE}"
    ExecWait '"$INSTDIR\${EXE}" --quit'
    StrCpy $R0 0
    ${Do}
      ClearErrors
      FileOpen $R1 "$INSTDIR\${EXE}" a
      ${IfNot} ${Errors}
        FileClose $R1
        ${Break}
      ${EndIf}
      IntOp $R0 $R0 + 1
      ${If} $R0 > 60
        ; still running after 30 s (e.g. a dialog is open): end it
        nsExec::Exec 'taskkill /F /IM ${EXE}'
        Sleep 1000
        ${Break}
      ${EndIf}
      Sleep 500
    ${Loop}
  ${EndIf}
!macroend

Section "Install"
  SetOutPath "$INSTDIR"
  !insertmacro CloseApp
  SetOverwrite on
  File "${SRC}\${EXE}"
  File "${SRC}\${EXE}.config"
  File "${SRC}\Microsoft.Web.WebView2.Core.dll"
  File "${SRC}\Microsoft.Web.WebView2.WinForms.dll"
  SetOutPath "$INSTDIR\runtimes\win-x64\native"
  File "${SRC}\runtimes\win-x64\native\WebView2Loader.dll"
  SetOutPath "$INSTDIR\runtimes\win-arm64\native"
  File "${SRC}\runtimes\win-arm64\native\WebView2Loader.dll"
  SetOutPath "$INSTDIR\runtimes\win-x86\native"
  File "${SRC}\runtimes\win-x86\native\WebView2Loader.dll"
  SetOutPath "$INSTDIR"
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Start menu + desktop shortcuts (kept as they are on an update)
  ${If} $Update != "1"
    CreateShortcut "$SMPROGRAMS\${APPNAME}.lnk" "$INSTDIR\${EXE}" "" "$INSTDIR\${EXE}" 0
    CreateShortcut "$DESKTOP\${APPNAME}.lnk" "$INSTDIR\${EXE}" "" "$INSTDIR\${EXE}" 0
  ${EndIf}

  ; baaksal:// = end of Google sign-in in the browser (the app also writes this at every start)
  WriteRegStr HKCU "Software\Classes\baaksal" "" "URL:Baak SHOILI sign-in"
  WriteRegStr HKCU "Software\Classes\baaksal" "URL Protocol" ""
  WriteRegStr HKCU "Software\Classes\baaksal\DefaultIcon" "" '"$INSTDIR\${EXE}",0'
  WriteRegStr HKCU "Software\Classes\baaksal\shell\open\command" "" '"$INSTDIR\${EXE}" "%1"'

  ; Apps & features entry
  WriteRegStr HKCU "${UNKEY}" "DisplayName" "${APPNAME}"
  WriteRegStr HKCU "${UNKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNKEY}" "Publisher" "BUSINESS ADVANCED AUTOMATION KEYHOLDERS (BAAK)"
  WriteRegStr HKCU "${UNKEY}" "DisplayIcon" '"$INSTDIR\${EXE}",0'
  WriteRegStr HKCU "${UNKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNKEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "${UNKEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegStr HKCU "${UNKEY}" "URLInfoAbout" "https://github.com/engr-shahriar/baaknet"
  WriteRegDWORD HKCU "${UNKEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNKEY}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  WriteRegDWORD HKCU "${UNKEY}" "EstimatedSize" $0

  ; WebView2 Runtime is part of Windows 11; on an old Windows 10 without it the app offers the download
  ${If} $Update == "1"
    Exec '"$INSTDIR\${EXE}" --updated'
  ${ElseIf} ${Silent}
    Exec '"$INSTDIR\${EXE}"'
  ${EndIf}
SectionEnd

Section "Uninstall"
  IfFileExists "$INSTDIR\${EXE}" 0 +3
    ExecWait '"$INSTDIR\${EXE}" --quit'
    Sleep 1500
  nsExec::Exec 'taskkill /F /IM ${EXE}'
  Delete "$INSTDIR\${EXE}"
  Delete "$INSTDIR\${EXE}.config"
  Delete "$INSTDIR\Microsoft.Web.WebView2.Core.dll"
  Delete "$INSTDIR\Microsoft.Web.WebView2.WinForms.dll"
  RMDir /r "$INSTDIR\runtimes"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\${APPNAME}.lnk"
  Delete "$DESKTOP\${APPNAME}.lnk"
  DeleteRegKey HKCU "Software\Classes\baaksal"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "BaakSHOILI"
  DeleteRegKey HKCU "${UNKEY}"
  MessageBox MB_YESNO "Also delete the app's settings, sign-in and cache ($APPDATA\BaakSHOILI and $LOCALAPPDATA\BaakSHOILI)?" /SD IDNO IDNO keep
    RMDir /r "$APPDATA\BaakSHOILI"
    RMDir /r "$LOCALAPPDATA\BaakSHOILI"
  keep:
SectionEnd
