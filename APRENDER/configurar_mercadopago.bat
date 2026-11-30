@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ============================================================
echo  TS SISTEM X - Ligar o Mercado Pago (receber mensalidades)
echo ============================================================
set MPTOKEN=
for /f "usebackq tokens=1,* delims==" %%a in (".env.dev") do if "%%a"=="MP_ACCESS_TOKEN" set MPTOKEN=%%b
if "%MPTOKEN%"=="" (
  echo [ERRO] Nao achei MP_ACCESS_TOKEN no arquivo .env.dev
  pause & exit /b 1
)
where supabase >nul 2>nul
if errorlevel 1 (
  echo [ERRO] O Supabase CLI nao esta instalado. Veja o PASSO 1 do GUIA_MERCADO_PAGO.html
  pause & exit /b 1
)
echo.
echo [1/3] Login no Supabase (abre o navegador, clique em autorizar)...
call supabase login
echo.
echo [2/3] Guardando o Access Token no Supabase (fica so la, nunca vai pro cliente)...
call supabase secrets set MP_ACCESS_TOKEN=%MPTOKEN% --project-ref atptwsxkzgshmlfiqmqp
echo.
echo [3/3] Publicando a funcao de cobranca...
call supabase functions deploy mp-mensalidade --no-verify-jwt --project-ref atptwsxkzgshmlfiqmqp
echo.
echo Pronto! Agora abra o sistema ^> Login ^> Area do Desenvolvedor ^> "Verificar agora".
pause
