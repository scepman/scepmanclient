<#
.SYNOPSIS
    Writes sensitive content to a file that is only accessible by the current user.

.DESCRIPTION
    On Linux and macOS the content is written to a new temporary file in the target folder that is created
    exclusively (O_EXCL) with mode 0600, and the temporary file is then renamed over the destination. This way
    the data is never readable by other users: no file with looser permissions exists at any point, and an
    existing destination file is replaced rather than reused, so descriptors other users may already hold on it
    never see the new content.
    On Linux and macOS this requires PowerShell 7.3 or later (.NET 7+); older versions cannot create a file
    with restricted permissions atomically, so the function refuses to write.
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

    $TempCreated = $false
    try {
        $OptionsType = 'System.IO.FileStreamOptions' -as [Type]
        If (-not ($OptionsType -and $OptionsType.GetProperty('UnixCreateMode'))) {
            # Creating the file with mode 0600 and writing to it must happen on the same handle. Older .NET
            # cannot set the mode at creation, so refuse rather than risk exposing the content.
            throw "$($MyInvocation.MyCommand): Writing private key material securely on Linux/macOS requires PowerShell 7.3 or later."
        }

        # Create the file exclusively (O_EXCL, never follows an existing path) with mode 0600 and write on the same handle
        $Options = [System.IO.FileStreamOptions]::new()
        $Options.Mode = [System.IO.FileMode]::CreateNew
        $Options.Access = [System.IO.FileAccess]::Write
        $Options.Share = [System.IO.FileShare]::None
        $Options.UnixCreateMode = [Enum]::Parse([System.IO.UnixFileMode], 'UserRead, UserWrite')
        $Stream = [System.IO.FileStream]::new($TempPath, $Options)
        $TempCreated = $true

        try {
            $Stream.Write($Content, 0, $Content.Length)
            $Stream.Flush($true)
        } finally {
            $Stream.Dispose()
        }

        [System.IO.File]::Move($TempPath, $FullPath, $true)
    } catch {
        # Only clean up a temporary file this function created itself
        If ($TempCreated -and (Test-Path -LiteralPath $TempPath)) {
            Remove-Item -LiteralPath $TempPath -Force -ErrorAction SilentlyContinue
        }
        throw
    }

    Write-Verbose "$($MyInvocation.MyCommand): Wrote $FullPath with permissions restricted to the current user"
}
