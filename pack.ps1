# NextWQ Windows 打包脚本
# 用法：在项目根目录执行 .\pack.ps1
# 产物：dist\NextWQ\ 便携目录 与 dist\NextWQ-Portable.zip 单压缩包
# 依赖：已安装 Flet CLI（pip install flet）

$ErrorActionPreference = "Stop"
# 脚本定位到自身所在目录，保证任意位置调用都能工作
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root
# 强制 Python 子进程使用 UTF-8，避免中文路径/输出乱码
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

Write-Host "Building NextWQ for Windows..." -ForegroundColor Cyan
# 清理缓存后构建，规避 flet build 的 CMake 缓存问题（如 No target "miniqq_detect"）
flet build windows --clear-cache

$BuildDir = Join-Path $Root "build\windows"
$DistDir = Join-Path $Root "dist"
$PortableDir = Join-Path $DistDir "NextWQ"
$ZipPath = Join-Path $DistDir "NextWQ-Portable.zip"

# 兼容旧版 pyproject 命名：若产物仍叫 miniqq-detect.exe 则重命名为 NextWQ.exe
if (-not (Test-Path (Join-Path $BuildDir "NextWQ.exe"))) {
    if (Test-Path (Join-Path $BuildDir "miniqq-detect.exe")) {
        Rename-Item (Join-Path $BuildDir "miniqq-detect.exe") "NextWQ.exe"
    }
}

# 构建产物校验：找不到 exe 直接终止
if (-not (Test-Path (Join-Path $BuildDir "NextWQ.exe"))) {
    throw "Build failed: NextWQ.exe not found in build\windows"
}

Write-Host "Creating portable package..." -ForegroundColor Cyan
# 组装便携目录：清空旧产物后整体拷贝
if (Test-Path $PortableDir) { Remove-Item $PortableDir -Recurse -Force }
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
Copy-Item $BuildDir $PortableDir -Recurse

# 打包为单个 zip 分发
if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }
Compress-Archive -Path $PortableDir -DestinationPath $ZipPath

Write-Host ""
Write-Host "Done." -ForegroundColor Green
Write-Host "  Portable folder: $PortableDir"
Write-Host "  Single zip file: $ZipPath"
Write-Host ""
Write-Host "Send the zip to others: unzip and run NextWQ.exe" -ForegroundColor Yellow
