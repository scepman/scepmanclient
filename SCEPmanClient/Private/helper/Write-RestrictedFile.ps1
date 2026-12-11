<#
.SYNOPSIS
    Writes sensitive content to a file that is only accessible by the current user.

.DESCRIPTION
    On Linux and macOS the content is written to a new temporary file in the target folder that is created
    exclusively (O_EXCL) with mode 0600, and the temporary file is then renamed over the destination. This way
    the data is never readable by other users: no file with looser permissions exists at any point, and an
    existing destination file is replaced rather than reused, so descriptors other users may already hold on it
    never see the new content.
    On Windows the content is written directly; the file inherits the ACL of its parent folder.

.PARAMETER FilePath
    The path of the file to write.

.PARAMETER Content
    The bytes to write.

.EXAMPLE
    Write-RestrictedFile -FilePath '/home/user/key.pem' -Content $Bytes
#>

Function Write-RestrictedFile {
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory)]
        [String]$FilePath,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [Byte[]]$Content
    )

    $FullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($FilePath)

    If ($PSVersionTable.PSVersion.Major -lt 6 -or $IsWindows) {
        [System.IO.File]::WriteAllBytes($FullPath, $Content)
        Return
    }

    $Directory = [System.IO.Path]::GetDirectoryName($FullPath)
    $TempPath = Join-Path $Directory ".$([System.IO.Path]::GetFileName($FullPath)).$([guid]::NewGuid().ToString('N')).tmp"

    try {
        $OptionsType = 'System.IO.FileStreamOptions' -as [Type]
        If ($OptionsType -and $OptionsType.GetProperty('UnixCreateMode')) {
            # .NET 7+ (PowerShell 7.3+): create the file atomically with mode 0600
            $Options = [System.IO.FileStreamOptions]::new()
            $Options.Mode = [System.IO.FileMode]::CreateNew
            $Options.Access = [System.IO.FileAccess]::Write
            $Options.Share = [System.IO.FileShare]::None
            $Options.UnixCreateMode = [Enum]::Parse([System.IO.UnixFileMode], 'UserRead, UserWrite')
            $Stream = [System.IO.FileStream]::new($TempPath, $Options)
        } Else {
            # Older .NET: let the shell create the file exclusively (noclobber) under a restrictive umask
            & sh -c 'umask 077 && set -C && : > "$1"' sh $TempPath
            If ($LASTEXITCODE -ne 0) {
                throw "$($MyInvocation.MyCommand): Failed to create restricted file $TempPath"
            }
            $Stream = [System.IO.FileStream]::new($TempPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        }

        try {
            $Stream.Write($Content, 0, $Content.Length)
            $Stream.Flush($true)
        } finally {
            $Stream.Dispose()
        }

        [System.IO.File]::Move($TempPath, $FullPath, $true)
    } catch {
        If (Test-Path -LiteralPath $TempPath) {
            Remove-Item -LiteralPath $TempPath -Force -ErrorAction SilentlyContinue
        }
        throw
    }

    Write-Verbose "$($MyInvocation.MyCommand): Wrote $FullPath with permissions restricted to the current user"
}
