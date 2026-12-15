; NSIS hooks for Aegis VPN.
; The installer runs elevated, so it is the right place to install the bundled
; WireGuard and register the privileged helper service. The helper binary lives
; in resources\helper and only exposes a fixed RPC surface over a named pipe.

!macro customInstall
  ; WireGuard ships inside the installer as an MSI, so a fresh machine needs no
  ; separate download. An existing installation is left untouched.
  ${IfNot} ${FileExists} "$PROGRAMFILES64\WireGuard\wireguard.exe"
    ${IfNot} ${FileExists} "$PROGRAMFILES\WireGuard\wireguard.exe"
      DetailPrint "Installing WireGuard..."
      ExecWait 'msiexec.exe /i "$INSTDIR\resources\wireguard\wireguard-amd64.msi" /qn /norestart DO_NOT_LAUNCH=1' $0
      ${If} $0 != 0
        DetailPrint "WireGuard setup returned $0"
      ${EndIf}
    ${EndIf}
  ${EndIf}

  ; The helper service needs WireGuard present, so it is registered afterwards.
  DetailPrint "Installing Aegis VPN Helper service..."
  ExecWait '"$INSTDIR\resources\helper\aegis-helper.exe" install' $0
  ${If} $0 != 0
    DetailPrint "Helper service install returned $0"
  ${EndIf}
!macroend

!macro customUnInstall
  DetailPrint "Removing Aegis VPN Helper service..."
  ; uninstall releases the kill switch and removes the tunnel first.
  ExecWait '"$INSTDIR\resources\helper\aegis-helper.exe" uninstall'
!macroend
