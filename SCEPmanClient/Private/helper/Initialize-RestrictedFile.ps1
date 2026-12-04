<#
.SYNOPSIS
    Creates (or truncates) a file that is only accessible by the current user.

.DESCRIPTION
    On Linux and macOS the file is created empty with mode 0600 so that sensitive content written afterwards
    (e.g. private keys) is never readable by other users. On Windows this is a no-op; the file inherits the
    ACL of its parent folder.

.PARAMETER FilePath
    The path of the file to create.

.EXAMPLE
    Initialize-RestrictedFile -FilePath '/home/user/key.pem'
#>

Function Initialize-RestrictedFile {
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory)]
        [String]$FilePath
    )

    If ($PSVersionTable.PSVersion.Major -lt 6 -or $IsWindows) {
        Return
    }

    $FullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($FilePath)

    [System.IO.File]::WriteAllBytes($FullPath, [byte[]]@())

    $UnixFileModeType = 'System.IO.UnixFileMode' -as [Type]
    If ($UnixFileModeType) {
        [System.IO.File]::SetUnixFileMode($FullPath, [Enum]::Parse($UnixFileModeType, 'UserRead, UserWrite'))
    } Else {
        & chmod 600 $FullPath
        If ($LASTEXITCODE -ne 0) {
            throw "$($MyInvocation.MyCommand): Failed to restrict permissions of $FullPath"
        }
    }

    Write-Verbose "$($MyInvocation.MyCommand): Restricted permissions of $FullPath to the current user"
}
