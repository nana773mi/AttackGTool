@echo off
setlocal

set "SCRIPT_DIR=%~dp0"
set "TARGET_INPUT=%SCRIPT_DIR%input_IVN.P"

if "%~1"=="" (
    set /p "INPUT_PATH=Please enter the path to input_IVN.P: "
) else (
    set "INPUT_PATH=%~1"
)

if not exist "%INPUT_PATH%" (
    echo Error: input file not found: "%INPUT_PATH%"
    exit /b 1
)

for %%I in ("%INPUT_PATH%") do set "INPUT_FULL=%%~fI"
for %%I in ("%TARGET_INPUT%") do set "TARGET_FULL=%%~fI"

if /I not "%INPUT_FULL%"=="%TARGET_FULL%" (
    copy /Y "%INPUT_FULL%" "%TARGET_INPUT%" >nul
    if errorlevel 1 (
        echo Error: failed to copy input file to "%TARGET_INPUT%"
        exit /b 1
    )
)

pushd "%SCRIPT_DIR%" || exit /b 1

docker run -it --rm -v "%CD%:/data" carval-final /bin/sh -lc "./carval_infer.sh -v /data/input_IVN.P && cp AttackGraph.dot /data/"
if errorlevel 1 (
    popd
    echo Error: CARVAL docker inference failed.
    exit /b 1
)

python .\risk_assessment.py
set "PY_STATUS=%ERRORLEVEL%"

popd
exit /b %PY_STATUS%
