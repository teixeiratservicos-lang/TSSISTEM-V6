@echo off
setlocal EnableDelayedExpansion
title Gerador do TS SISTEM X (.exe)
color 0A
cd /d "%~dp0"

echo ========================================================
echo    GERANDO O TS SISTEM X (.EXE COM TUDO EMBUTIDO)
echo ========================================================
echo.

REM ---------- 0. confere os arquivos desta pasta ----------
if not exist "app.py" goto erro_app
if not exist "requirements.txt" goto erro_req
set "HTML="
set "TPL="
if exist "templates\ts_sistem_x*.html" (
    for %%F in (templates\ts_sistem_x*.html) do set "HTML=%%F"
    set "TPL=--add-data templates;templates"
) else (
    for %%F in (ts_sistem_x*.html) do set "HTML=%%F"
    if defined HTML set "TPL=--add-data !HTML!;."
)
if not defined HTML goto erro_html
echo Arquivos encontrados: app.py + !HTML!
findstr /C:"strip() or ''" app.py >nul 2>&1
if !errorlevel! equ 0 (
    echo.
    echo [AVISO] A chave publica de atualizacao ^(UPD_PUBKEY^) ainda nao foi colada no app.py.
    echo         O .exe sera gerado, mas SEM atualizacao automatica. Ctrl+C para cancelar ou
    echo         qualquer tecla para continuar.
    pause >nul
)
echo.

REM ---------- 1. procura o Python ----------
set "PY="
py -3 --version >nul 2>&1
if !errorlevel! equ 0 set "PY=py -3"
if not defined PY (
    python --version >nul 2>&1
    if !errorlevel! equ 0 set "PY=python"
)
if not defined PY (
    for /d %%D in ("%LocalAppData%\Programs\Python\Python*") do if exist "%%D\python.exe" set PY="%%D\python.exe"
)
if not defined PY (
    for /d %%D in ("%ProgramFiles%\Python*") do if exist "%%D\python.exe" set PY="%%D\python.exe"
)
if not defined PY (
    for /d %%D in ("C:\Python*") do if exist "%%D\python.exe" set PY="%%D\python.exe"
)
if not defined PY goto erro_python
echo Python encontrado: !PY!
echo.

REM ---------- 2. instala os modulos (fiscal + servidor + PyInstaller) ----------
echo Instalando modulos (cryptography, lxml, flask, requests, waitress, pyinstaller)...
!PY! -m pip install --upgrade pip >nul 2>&1
!PY! -m pip install -r requirements.txt
if !errorlevel! neq 0 goto erro_pip
echo.

REM ---------- 3. cloudflared (acesso de qualquer lugar) + gera o .exe ----------
if not exist "cloudflared.exe" (
    echo Baixando o cloudflared.exe ^(acesso de fora da loja^)...
    powershell -NoProfile -Command "try { Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe' -OutFile 'cloudflared.exe' } catch { exit 1 }"
)
set "CFD="
if exist "cloudflared.exe" (set "CFD=--add-binary cloudflared.exe;.") else echo [AVISO] cloudflared.exe nao baixado: o .exe tentara baixar sozinho na 1a execucao no cliente.
set "ICON="
if exist "icone.ico" set "ICON=--icon icone.ico"
echo Gerando o executavel (leva alguns minutos)...
!PY! -m PyInstaller --noconfirm --clean --onefile --noconsole --name TS_SistemX !ICON! ^
  --hidden-import lxml._elementpath --hidden-import lxml.etree --hidden-import waitress ^
  --hidden-import cryptography.hazmat.primitives.asymmetric.ed25519 ^
  !TPL! !CFD! app.py
if !errorlevel! neq 0 goto erro_build
if not exist "dist\TS_SistemX.exe" goto erro_build

REM ---------- 4. monta a pasta de entrega ----------
if exist "ENTREGA" rmdir /s /q "ENTREGA"
mkdir "ENTREGA"
copy /y "dist\TS_SistemX.exe" "ENTREGA\" >nul

echo.
echo ========================================================
echo    PRONTO!  Pasta para entregar ao cliente:
echo    %~dp0ENTREGA
echo.
echo    Entregue SOMENTE o TS_SistemX.exe (sem a pasta data).
echo    Nao precisa instalar Python nem modulos no cliente:
echo    o modulo fiscal e o acesso de fora ja estao dentro do .exe.
echo ========================================================
echo.
pause
exit /b 0

:erro_app
echo [ERRO] app.py nao encontrado nesta pasta.
goto fim_erro
:erro_req
echo [ERRO] requirements.txt nao encontrado nesta pasta.
goto fim_erro
:erro_html
echo [ERRO] Nenhum ts_sistem_x*.html encontrado. Coloque-o na pasta "templates" ao lado do app.py.
goto fim_erro
:erro_python
echo [ERRO] Python nao encontrado neste computador.
echo 1. Baixe o Python 3.11 ou 3.12 (64 bits) em: https://www.python.org/downloads/
echo 2. Na instalacao, MARQUE "Add Python to PATH".
echo 3. Rode este arquivo novamente.
goto fim_erro
:erro_pip
echo [ERRO] Falha ao instalar os modulos. Verifique a internet e tente de novo.
goto fim_erro
:erro_build
echo [ERRO] Falha ao gerar o .exe. Role a tela acima para ver o motivo.
:fim_erro
echo.
pause
exit /b 1
