Unicode true
!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"

!define APPNAME "MiniGuard"
!define APPVER "1.0.0"
!define UNINSTKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\MiniGuard"
!ifndef DIST
  !define DIST "..\dist"
!endif

Name "${APPNAME}"
!ifndef OUTFILE
  !define OUTFILE "MiniGuard_Setup.exe"
!endif
; /DARCH_X64 または /DARCH_X86 を付けると専用インストーラーになる(未指定なら自動判定の両対応版)
OutFile "${OUTFILE}"
RequestExecutionLevel admin
InstallDir "$PROGRAMFILES\MiniGuard"
SetCompressor /SOLID lzma
BrandingText "MiniGuard ${APPVER}"

!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TITLE "MiniGuard セットアップ"
!define MUI_WELCOMEPAGE_TEXT "MiniGuard ウイルス対策ソフトをインストールします。$\r$\n$\r$\n・ファイルのスキャン、リアルタイム保護$\r$\n・ネットワーク異常の検知と自動対処$\r$\n・Windows 起動時の自動起動(管理者権限・UACの確認なし)$\r$\n$\r$\n「次へ」を押してください。"
!define MUI_FINISHPAGE_RUN "$INSTDIR\MiniGuard.exe"
!define MUI_FINISHPAGE_RUN_TEXT "MiniGuard を今すぐ起動する"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Japanese"

VIProductVersion "1.0.0.0"
VIAddVersionKey /LANG=${LANG_JAPANESE} "ProductName" "MiniGuard"
VIAddVersionKey /LANG=${LANG_JAPANESE} "LegalCopyright" "MiniGuard"
VIAddVersionKey /LANG=${LANG_JAPANESE} "FileDescription" "MiniGuard Setup"
VIAddVersionKey /LANG=${LANG_JAPANESE} "FileVersion" "${APPVER}"
VIAddVersionKey /LANG=${LANG_JAPANESE} "ProductVersion" "${APPVER}"

Function .onInit
  !ifdef ARCH_X64
    ${IfNot} ${RunningX64}
      MessageBox MB_OK|MB_ICONSTOP "このインストーラーは 64bit 版 Windows 専用です。$\r$\nx86 版のインストーラーを使ってください。" /SD IDOK
      Abort
    ${EndIf}
  !endif
  ${If} ${RunningX64}
    SetRegView 64
    StrCpy $INSTDIR "$PROGRAMFILES64\MiniGuard"
  ${EndIf}
  ReadRegStr $0 HKLM "Software\MiniGuard" "InstallDir"
  ${If} $0 != ""
    StrCpy $INSTDIR $0
  ${EndIf}
FunctionEnd

Section "MiniGuard 本体(必須)" SecMain
  SectionIn RO
  SetShellVarContext all

  ; 動作中なら終了してから上書きする
  nsExec::Exec 'taskkill /F /IM MiniGuard.exe'
  Pop $0
  Sleep 800

  SetOutPath "$INSTDIR"
  !ifdef ARCH_X64
    File "/oname=MiniGuard.exe" "${DIST}\MiniGuard_x64.exe"
  !else ifdef ARCH_X86
    File "/oname=MiniGuard.exe" "${DIST}\MiniGuard_x86.exe"
  !else
    ${If} ${RunningX64}
      File "/oname=MiniGuard.exe" "${DIST}\MiniGuard_x64.exe"
    ${Else}
      File "/oname=MiniGuard.exe" "${DIST}\MiniGuard_x86.exe"
    ${EndIf}
  !endif
  File "${DIST}\signatures.txt"
  File "${DIST}\feeds.txt"
  File "${DIST}\hashfeeds.txt"
  ; ユーザーが編集するファイルは、更新時に上書きしない
  SetOverwrite off
  File "${DIST}\blocklist.txt"
  File "${DIST}\exclusions.txt"
  SetOverwrite on

  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKLM "Software\MiniGuard" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "${UNINSTKEY}" "DisplayName" "MiniGuard ウイルス対策"
  WriteRegStr HKLM "${UNINSTKEY}" "DisplayVersion" "${APPVER}"
  WriteRegStr HKLM "${UNINSTKEY}" "Publisher" "MiniGuard"
  WriteRegStr HKLM "${UNINSTKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINSTKEY}" "DisplayIcon" "$INSTDIR\MiniGuard.exe"
  WriteRegStr HKLM "${UNINSTKEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKLM "${UNINSTKEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINSTKEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINSTKEY}" "NoRepair" 1

  CreateDirectory "$SMPROGRAMS\MiniGuard"
  CreateShortcut "$SMPROGRAMS\MiniGuard\MiniGuard.lnk" "$INSTDIR\MiniGuard.exe"
  CreateShortcut "$SMPROGRAMS\MiniGuard\MiniGuard のアンインストール.lnk" "$INSTDIR\Uninstall.exe"

SectionEnd

Section "デスクトップにショートカットを作成" SecDesktop
  SetShellVarContext all
  CreateShortcut "$DESKTOP\MiniGuard.lnk" "$INSTDIR\MiniGuard.exe"
SectionEnd

Section "Windows 起動時に自動起動する" SecAuto
SectionEnd

Function .onInstSuccess
  ; 「Windows起動時に自動起動」を外した場合は、設定に記録する
  SectionGetFlags ${SecAuto} $0
  IntOp $0 $0 & ${SF_SELECTED}
  ${If} $0 == 0
    CreateDirectory "$LOCALAPPDATA\MiniGuard"
    FileOpen $1 "$LOCALAPPDATA\MiniGuard\settings.txt" a
    FileSeek $1 0 END
    FileWrite $1 "$\r$\nautostart=0$\r$\n"
    FileClose $1
  ${EndIf}

  ; サイレントインストール時は、バックグラウンドで起動して自動起動を登録する
  ${If} ${Silent}
    Exec '"$INSTDIR\MiniGuard.exe" /background'
  ${EndIf}
FunctionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecMain} "MiniGuard 本体と設定ファイルをインストールします。"
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} "デスクトップにショートカットを作ります。"
  !insertmacro MUI_DESCRIPTION_TEXT ${SecAuto} "ログオン時にバックグラウンドで自動起動します。管理者権限のタスクとして登録するため、UACの確認は出ません。"
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Section "Uninstall"
  SetShellVarContext all
  ${If} ${RunningX64}
    SetRegView 64
  ${EndIf}

  nsExec::Exec 'taskkill /F /IM MiniGuard.exe'
  Pop $0
  Sleep 800
  nsExec::Exec 'schtasks /Delete /TN "MiniGuard" /F'
  Pop $0
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "MiniGuard"

  Delete "$INSTDIR\MiniGuard.exe"
  Delete "$INSTDIR\signatures.txt"
  Delete "$INSTDIR\feeds.txt"
  Delete "$INSTDIR\hashfeeds.txt"
  Delete "$INSTDIR\blocklist.txt"
  Delete "$INSTDIR\exclusions.txt"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  Delete "$SMPROGRAMS\MiniGuard\MiniGuard.lnk"
  Delete "$SMPROGRAMS\MiniGuard\MiniGuard のアンインストール.lnk"
  RMDir "$SMPROGRAMS\MiniGuard"
  Delete "$DESKTOP\MiniGuard.lnk"

  DeleteRegKey HKLM "${UNINSTKEY}"
  DeleteRegKey HKLM "Software\MiniGuard"

  MessageBox MB_YESNO|MB_DEFBUTTON2 "隔離したファイル、ログ、設定もすべて削除しますか?$\r$\n(隔離したファイルは復元できなくなります)" /SD IDNO IDNO keepdata
    RMDir /r "$LOCALAPPDATA\MiniGuard"
  keepdata:
SectionEnd
