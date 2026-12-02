import { chmodSync, closeSync, existsSync, lstatSync, mkdirSync, openSync, readFileSync, rmSync, writeSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { atomicWriteFile } from './atomic-fs.mjs';
import { extractStandaloneOAuthEnvelopeMeta, sshConnectionKey } from './ssh-account.mjs';
import { appendWslEnv, isWslEnvironment, isWslInteropEnabled, wslDistroName } from './wsl.mjs';

export const ACTIVE_TARGET = 'gemini:antigravity';
export const ACTIVE_USERNAME = 'antigravity';
export const ACTIVE_SERVICE = 'gemini';
export const VAULT_SERVICE = 'agy-powertools-account';
export const SSH_VAULT_SERVICE = 'agy-powertools-ssh-account';
export const SECRET_SERVICE = 'agy-powertools-secret';

const ACCOUNT_ID_RE = /^[a-zA-Z0-9_-]{1,64}$/;
const SSH_HOST_SCOPE_RE = /^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,47}$/;
const SSH_HOST_UNSAFE_RE = /[\x00-\x20\x7f`'"\\;$|&<>]/;
const SSH_ENVELOPE_TARGET_RE = /^agy-powertools:(?:wsl:[^:]+:)?ssh:/;
const MAX_PROTECTED_SSH_ENVELOPE_BYTES = 256 * 1024;
const SECRET_HASH_RE = /^[a-f0-9]{16,64}$/;
const SECRET_CONTROL_RE = /[\x00-\x1f\x7f]/;
const MAC_UNAVAILABLE_RE = /-25308|-25293|interaction not allowed|keychain.*locked/i;
const LINUX_UNAVAILABLE_RE = /cannot autolaunch d-bus|org\.freedesktop\.secrets|no such interface|cannot connect to|dbus|keyring.*locked|serviceunknown/i;
const CRED_EMAIL_RE = /^[^\s@"\\]+@[^\s@"\\]+\.[^\s@"\\]+$/;
const REFRESH_HASH_RE = /^[a-f0-9]{12}$/;
const GO_KEYRING_B64_PREFIX = 'go-keyring-base64:';
const BASE64_BODY_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const MAX_UNWRAP_DEPTH = 2;

function normalizeEmail(email) {
  const value = String(email || '').trim().toLowerCase();
  return CRED_EMAIL_RE.test(value) ? value : '';
}

function normalizeRefreshHash(value) {
  const clean = String(value || '').trim().toLowerCase();
  return REFRESH_HASH_RE.test(clean) ? clean : '';
}

function hashSecretLower(secret) {
  const clean = typeof secret === 'string' ? secret.trim() : '';
  if (!clean) return '';
  const buf = Buffer.from(clean, 'utf8');
  try {
    return createHash('sha256').update(buf).digest('hex').slice(0, 12).toLowerCase();
  } finally {
    buf.fill(0);
  }
}

function decodeStrictBase64(encoded) {
  const compact = String(encoded || '').replace(/\s+/g, '');
  if (!compact || !BASE64_BODY_RE.test(compact)) return null;
  const decoded = Buffer.from(compact, 'base64');
  return decoded.length ? decoded : null;
}

function extractCredentialMetaInternal(bufferOrText, depth = 0) {
  if (!bufferOrText || depth > MAX_UNWRAP_DEPTH) return { email: '', refreshHash: '' };
  try {
    const text = Buffer.isBuffer(bufferOrText) ? bufferOrText.toString('utf8') : String(bufferOrText);
    const trimmed = text.trim();
    if (trimmed.startsWith(GO_KEYRING_B64_PREFIX)) {
      if (depth >= MAX_UNWRAP_DEPTH) return { email: '', refreshHash: '' };
      const decoded = decodeStrictBase64(trimmed.slice(GO_KEYRING_B64_PREFIX.length));
      if (!decoded) return { email: '', refreshHash: '' };
      try {
        return extractCredentialMetaInternal(decoded, depth + 1);
      } finally {
        decoded.fill(0);
      }
    }
    if (!trimmed.startsWith('{')) return { email: '', refreshHash: '' };
    const parsed = JSON.parse(trimmed);
    if (parsed && typeof parsed === 'object') {
      let email = normalizeEmail(parsed.id_token_email);
      let refreshHash = hashSecretLower(
        (parsed.token && typeof parsed.token === 'object' ? parsed.token.refresh_token : '') ||
        (typeof parsed.refresh_token === 'string' ? parsed.refresh_token : '')
      );
      if ((!email || !refreshHash) && typeof parsed.token === 'string' && parsed.token && depth < MAX_UNWRAP_DEPTH) {
        const inner = decodeStrictBase64(parsed.token);
        if (inner) {
          try {
            const nested = extractCredentialMetaInternal(inner, depth + 1);
            if (!email) email = nested.email;
            if (!refreshHash) refreshHash = nested.refreshHash;
          } finally {
            inner.fill(0);
          }
        }
      }
      return { email, refreshHash };
    }
  } catch {}
  return { email: '', refreshHash: '' };
}

export function extractCredentialMeta(bufferOrText) {
  return extractCredentialMetaInternal(bufferOrText, 0);
}

export function extractCredentialEmail(bufferOrText) {
  return extractCredentialMetaInternal(bufferOrText, 0).email;
}

export function extractCredentialRefreshHash(bufferOrText) {
  return extractCredentialMetaInternal(bufferOrText, 0).refreshHash;
}

function mismatchResult(actualEmail, expectedEmail) {
  return {
    ok: false,
    mismatch: true,
    actualEmail,
    expectedEmail,
    error: actualEmail
      ? `当前系统凭据属于 ${actualEmail}，与目标账号 ${expectedEmail} 不一致，已跳过写入以防凭据串号`
      : `无法确认当前系统凭据属于目标账号 ${expectedEmail}，已跳过写入以防凭据串号`
  };
}

export function vaultTargetFor(accountId, { wslDistro = '' } = {}) {
  const id = String(accountId || '').trim();
  if (!ACCOUNT_ID_RE.test(id)) throw new Error('账号标识无效');
  const distro = String(wslDistro || '').trim().replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 48);
  return distro ? `agy-powertools:wsl:${distro}:account:${id}` : `agy-powertools:account:${id}`;
}

export function sshHostScope(host) {
  const label = host?.host ?? host;
  if (typeof label !== 'string') throw new Error('无效的 SSH 主机标识');
  const trimmed = label.trim();
  if (!trimmed || trimmed.length > 255 || trimmed.startsWith('-') || SSH_HOST_UNSAFE_RE.test(trimmed)) {
    throw new Error('无效的 SSH 主机标识');
  }
  const slug = trimmed
    .replace(/[^a-zA-Z0-9._-]/g, '_')
    .replace(/\.{2,}/g, '_')
    .replace(/^[.-]+/, '_')
    .slice(0, 32) || 'host';
  const digest = createHash('sha256').update(sshConnectionKey(host), 'utf8').digest('hex').slice(0, typeof host === 'string' ? 8 : 15);
  return `${slug}-${digest}`;
}

export function sshVaultTargetFor(host, accountId, { wslDistro = '' } = {}) {
  const id = String(accountId || '').trim();
  if (!ACCOUNT_ID_RE.test(id)) throw new Error('账号标识无效');
  const scope = sshHostScope(host);
  const distro = String(wslDistro || '').trim().replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 48);
  return distro ? `agy-powertools:wsl:${distro}:ssh:${scope}:account:${id}` : `agy-powertools:ssh:${scope}:account:${id}`;
}

export function secretTargetFor(scopeKey, { wslDistro = '' } = {}) {
  const raw = typeof scopeKey === 'string' ? scopeKey.trim() : '';
  if (!raw || raw.length > 256 || SECRET_CONTROL_RE.test(raw)) throw new Error('凭据标识无效');
  const digest = createHash('sha256').update(raw, 'utf8').digest('hex').slice(0, 32);
  const distro = String(wslDistro || '').trim().replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 48);
  return distro ? `${SECRET_SERVICE}:wsl:${distro}:${digest}` : `${SECRET_SERVICE}:${digest}`;
}

function splitPosixTarget(target) {
  if (target === ACTIVE_TARGET) return { service: ACTIVE_SERVICE, account: ACTIVE_USERNAME };
  const prefix = 'agy-powertools:account:';
  if (target.startsWith(prefix)) {
    const account = target.slice(prefix.length);
    if (!ACCOUNT_ID_RE.test(account)) throw new Error('账号标识无效');
    return { service: VAULT_SERVICE, account };
  }
  const sshPrefix = 'agy-powertools:ssh:';
  if (target.startsWith(sshPrefix)) {
    const rest = target.slice(sshPrefix.length);
    const sep = rest.indexOf(':account:');
    if (sep <= 0) throw new Error('不支持的凭据目标');
    const hostScope = rest.slice(0, sep);
    const accountId = rest.slice(sep + ':account:'.length);
    if (!SSH_HOST_SCOPE_RE.test(hostScope) || hostScope.includes('..') || !ACCOUNT_ID_RE.test(accountId)) {
      throw new Error('凭据标识无效');
    }
    return { service: SSH_VAULT_SERVICE, account: `${hostScope}:${accountId}` };
  }
  const secretPrefix = `${SECRET_SERVICE}:`;
  if (target.startsWith(secretPrefix)) {
    const account = target.slice(secretPrefix.length);
    if (!SECRET_HASH_RE.test(account)) throw new Error('凭据标识无效');
    return { service: SECRET_SERVICE, account };
  }
  throw new Error('不支持的凭据目标');
}

function shortHash(buffer) {
  return createHash('sha256').update(buffer).digest('hex').slice(0, 12).toUpperCase();
}

const WIN32_POLICY_REASON = 'constrained-language';
const WIN32_POLICY_ERROR = 'Windows PowerShell 受限语言模式（ConstrainedLanguage）或应用控制策略阻止了凭据库所需的操作。请联系系统管理员，确认组织是否允许 Powertools 使用 Windows 凭据管理器和 DPAPI。';
const WIN32_DPAPI_ERROR = 'Windows DPAPI credential envelope operation failed';
const WIN32_POLICY_ERROR_ID = '(?:CannotDefineNewType|CannotDefineNewTypeConstrainedLanguage|MethodInvocationNotSupportedInConstrainedLanguage|PropertySetterNotSupportedInConstrainedLanguage)';
const WIN32_POLICY_STDERR_RE = new RegExp(
  String.raw`^\s*\+\s*FullyQualifiedErrorId\s*:\s*${WIN32_POLICY_ERROR_ID}\b|^\s*(?:Add-Type\s*:\s*)?Definition of new types is not supported in this language mode\b|^\s*Add-Type\s*:[^\r\n]*\bConstrainedLanguage\b`,
  'im'
);
const WIN32_ADD_TYPE_DENIED_RE = /^\s*\+\s*CategoryInfo\s*:\s*PermissionDenied\s*:[^\r\n]*\[Add-Type\]/im;
const WIN32_NATIVE_ERROR_RE = /^(?:read|write|delete) failed: \d{1,10}$/;

const WIN32_POLICY_CHECK = `
$ErrorActionPreference = 'Stop'
if ($ExecutionContext.SessionState.LanguageMode -eq 'ConstrainedLanguage') {
  Write-Output '{"ok":false,"reason":"${WIN32_POLICY_REASON}"}'
  exit 1
}
`;

const WIN32_SCRIPT = `${WIN32_POLICY_CHECK}
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
Add-Type -ReferencedAssemblies System.Web.Extensions.dll -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Web.Script.Serialization;

public static class AgyWinCred {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  public struct CREDENTIAL {
    public uint Flags;
    public uint Type;
    public string TargetName;
    public string Comment;
    public long LastWritten;
    public uint CredentialBlobSize;
    public IntPtr CredentialBlob;
    public uint Persist;
    public uint AttributeCount;
    public IntPtr Attributes;
    public string TargetAlias;
    public string UserName;
  }

  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  public static extern bool CredReadW(string target, uint type, int reservedFlag, out IntPtr credentialPtr);

  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  public static extern bool CredWriteW([In] ref CREDENTIAL userCredential, uint flags);

  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  public static extern bool CredDeleteW(string target, uint type, int flags);

  [DllImport("advapi32.dll")]
  public static extern void CredFree(IntPtr cred);

  public static string ShortHash(byte[] bytes) {
    using (var sha = SHA256.Create()) {
      return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", "").Substring(0, 12);
    }
  }

  private static Dictionary<string, object> ParseObject(string text) {
    if (string.IsNullOrEmpty(text)) return null;
    string trimmed = text.Trim();
    if (!trimmed.StartsWith("{", StringComparison.Ordinal)) return null;
    return new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(trimmed);
  }

  private static bool IsSafeEmail(string value) {
    if (string.IsNullOrEmpty(value) || value.Length > 254) return false;
    int at = value.IndexOf('@');
    if (at <= 0 || at != value.LastIndexOf('@')) return false;
    int dot = value.IndexOf('.', at + 2);
    if (dot < 0 || dot >= value.Length - 1) return false;
    for (int i = 0; i < value.Length; i++) {
      char ch = value[i];
      if (ch <= 32 || ch >= 127 || ch == '"' || ch == '\\\\') return false;
    }
    return true;
  }

  private const string GoKeyringB64Prefix = "go-keyring-base64:";

  private static string HashSecretLower(string secret) {
    if (string.IsNullOrEmpty(secret)) return "";
    string trimmed = secret.Trim();
    if (trimmed.Length == 0) return "";
    byte[] buf = System.Text.Encoding.UTF8.GetBytes(trimmed);
    try {
      using (var sha = SHA256.Create()) {
        return BitConverter.ToString(sha.ComputeHash(buf)).Replace("-", "").Substring(0, 12).ToLowerInvariant();
      }
    } finally {
      Array.Clear(buf, 0, buf.Length);
    }
  }

  private static string ExtractEmailDepth(string text, int depth) {
    if (string.IsNullOrEmpty(text) || depth > 2) return "";
    string trimmed = text.Trim();
    if (trimmed.StartsWith(GoKeyringB64Prefix, StringComparison.Ordinal)) {
      if (depth >= 2) return "";
      string b64 = trimmed.Substring(GoKeyringB64Prefix.Length).Trim();
      if (string.IsNullOrEmpty(b64)) return "";
      byte[] decoded = Convert.FromBase64String(b64);
      try {
        if (decoded.Length == 0) return "";
        return ExtractEmailDepth(System.Text.Encoding.UTF8.GetString(decoded), depth + 1);
      } finally {
        Array.Clear(decoded, 0, decoded.Length);
      }
    }
    var data = ParseObject(trimmed);
    if (data == null) return "";
    object field;
    if (data.TryGetValue("id_token_email", out field)) {
      string direct = (field as string ?? "").Trim();
      if (IsSafeEmail(direct)) return direct.ToLowerInvariant();
    }
    if (depth < 2 && data.TryGetValue("token", out field)) {
      string b64 = (field as string ?? "").Trim();
      if (!string.IsNullOrEmpty(b64)) {
        byte[] inner = Convert.FromBase64String(b64);
        try {
          if (inner.Length > 0) {
            return ExtractEmailDepth(System.Text.Encoding.UTF8.GetString(inner), depth + 1);
          }
        } finally {
          Array.Clear(inner, 0, inner.Length);
        }
      }
    }
    return "";
  }

  private static string ExtractRefreshHashDepth(string text, int depth) {
    if (string.IsNullOrEmpty(text) || depth > 2) return "";
    string trimmed = text.Trim();
    if (trimmed.StartsWith(GoKeyringB64Prefix, StringComparison.Ordinal)) {
      if (depth >= 2) return "";
      string b64 = trimmed.Substring(GoKeyringB64Prefix.Length).Trim();
      if (string.IsNullOrEmpty(b64)) return "";
      byte[] decoded = Convert.FromBase64String(b64);
      try {
        if (decoded.Length == 0) return "";
        return ExtractRefreshHashDepth(System.Text.Encoding.UTF8.GetString(decoded), depth + 1);
      } finally {
        Array.Clear(decoded, 0, decoded.Length);
      }
    }
    var data = ParseObject(trimmed);
    if (data == null) return "";
    object field;
    if (data.TryGetValue("token", out field)) {
      var tokenObj = field as Dictionary<string, object>;
      object rtField;
      if (tokenObj != null && tokenObj.TryGetValue("refresh_token", out rtField)) {
        string rt = rtField as string;
        if (!string.IsNullOrEmpty(rt)) return HashSecretLower(rt);
      }
    }
    if (data.TryGetValue("refresh_token", out field)) {
      string rt = field as string;
      if (!string.IsNullOrEmpty(rt)) return HashSecretLower(rt);
    }
    if (depth < 2 && data.TryGetValue("token", out field)) {
      string b64 = (field as string ?? "").Trim();
      if (!string.IsNullOrEmpty(b64)) {
        byte[] inner = Convert.FromBase64String(b64);
        try {
          if (inner.Length > 0) {
            return ExtractRefreshHashDepth(System.Text.Encoding.UTF8.GetString(inner), depth + 1);
          }
        } finally {
          Array.Clear(inner, 0, inner.Length);
        }
      }
    }
    return "";
  }

  public static string ExtractEmail(byte[] bytes) {
    if (bytes == null || bytes.Length == 0) return "";
    try {
      return ExtractEmailDepth(System.Text.Encoding.UTF8.GetString(bytes), 0);
    } catch {}
    return "";
  }

  public static string ExtractRefreshHash(byte[] bytes) {
    if (bytes == null || bytes.Length == 0) return "";
    try {
      return ExtractRefreshHashDepth(System.Text.Encoding.UTF8.GetString(bytes), 0);
    } catch {}
    return "";
  }
}
"@
$op = $env:AGY_CRED_OP
$src = $env:AGY_CRED_SRC
$dst = $env:AGY_CRED_DST
$dstUser = $env:AGY_CRED_USER
$expectedEmail = if ([string]::IsNullOrEmpty($env:AGY_CRED_EXPECTED_EMAIL)) { '' } else { $env:AGY_CRED_EXPECTED_EMAIL.Trim().ToLowerInvariant() }
$expectedHash = if ([string]::IsNullOrEmpty($env:AGY_CRED_EXPECTED_HASH)) { '' } else { $env:AGY_CRED_EXPECTED_HASH.Trim().ToUpperInvariant() }
if ($op -eq 'has' -or $op -eq 'inspect') {
  $ptr = [IntPtr]::Zero
  if ([AgyWinCred]::CredReadW($src, 1, 0, [ref]$ptr)) {
    [byte[]]$bytes = $null
    try {
      $c = [System.Runtime.InteropServices.Marshal]::PtrToStructure($ptr, [Type][AgyWinCred+CREDENTIAL])
      $size = [int]$c.CredentialBlobSize
      $bytes = New-Object byte[] $size
      if ($size -gt 0 -and $c.CredentialBlob -ne [IntPtr]::Zero) {
        [System.Runtime.InteropServices.Marshal]::Copy($c.CredentialBlob, $bytes, 0, $size)
      }
      $hash = [AgyWinCred]::ShortHash($bytes)
      $email = [AgyWinCred]::ExtractEmail($bytes)
      $refreshHash = [AgyWinCred]::ExtractRefreshHash($bytes)
      $emailPart = if ([string]::IsNullOrEmpty($email)) { '' } else { ',"email":"' + $email + '"' }
      $refreshPart = if ([string]::IsNullOrEmpty($refreshHash)) { '' } else { ',"refreshHash":"' + $refreshHash + '"' }
      Write-Output ('{"ok":true,"exists":true,"bytes":' + $size + ',"hash":"' + $hash + '"' + $emailPart + $refreshPart + '}')
    } finally {
      if ($bytes -ne $null) { [Array]::Clear($bytes, 0, $bytes.Length) }
      [AgyWinCred]::CredFree($ptr)
    }
  } else {
    $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
    if ($err -eq 1168) {
      Write-Output '{"ok":true,"exists":false,"hash":""}'
    } else {
      Write-Output ('{"ok":false,"error":"read failed: ' + $err + '"}')
      exit 1
    }
  }
} elseif ($op -eq 'copy') {
  $ptr = [IntPtr]::Zero
  if (-not [AgyWinCred]::CredReadW($src, 1, 0, [ref]$ptr)) {
    $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
    Write-Output ('{"ok":false,"error":"read failed: ' + $err + '"}')
    exit 1
  }
  $blobCopy = [IntPtr]::Zero
  [byte[]]$bytes = $null
  try {
    $c = [System.Runtime.InteropServices.Marshal]::PtrToStructure($ptr, [Type][AgyWinCred+CREDENTIAL])
    $size = [int]$c.CredentialBlobSize
    $bytes = New-Object byte[] $size
    if ($size -gt 0 -and $c.CredentialBlob -ne [IntPtr]::Zero) {
      [System.Runtime.InteropServices.Marshal]::Copy($c.CredentialBlob, $bytes, 0, $size)
    }
    $email = [AgyWinCred]::ExtractEmail($bytes)
    $refreshHash = [AgyWinCred]::ExtractRefreshHash($bytes)
    if (-not [string]::IsNullOrEmpty($expectedEmail) -and $email -ne $expectedEmail) {
      Write-Output ('{"ok":false,"mismatch":true,"actualEmail":"' + $email + '","expectedEmail":"' + $expectedEmail + '","error":"credential email mismatch"}')
      exit 1
    }
    $hash = [AgyWinCred]::ShortHash($bytes)
    if (-not [string]::IsNullOrEmpty($expectedHash) -and $hash -ne $expectedHash) {
      Write-Output '{"ok":false,"error":"credential changed since inspection"}'
      exit 1
    }
    if ($size -gt 0) {
      $blobCopy = [System.Runtime.InteropServices.Marshal]::AllocHGlobal($size)
      [System.Runtime.InteropServices.Marshal]::Copy($bytes, 0, $blobCopy, $size)
    }
    $next = New-Object AgyWinCred+CREDENTIAL
    $next.Flags = 0
    $next.Type = 1
    $next.TargetName = $dst
    $next.Comment = $c.Comment
    $next.CredentialBlobSize = [uint32]$size
    $next.CredentialBlob = $blobCopy
    $next.Persist = if ($c.Persist -ne 0) { $c.Persist } else { 2 }
    $next.AttributeCount = 0
    $next.Attributes = [IntPtr]::Zero
    $next.TargetAlias = $null
    $next.UserName = if ([string]::IsNullOrEmpty($dstUser)) { $c.UserName } else { $dstUser }
    if (-not [AgyWinCred]::CredWriteW([ref]$next, 0)) {
      $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
      Write-Output ('{"ok":false,"error":"write failed: ' + $err + '"}')
      exit 1
    }
    $emailPart = if ([string]::IsNullOrEmpty($email)) { '' } else { ',"email":"' + $email + '"' }
    $refreshPart = if ([string]::IsNullOrEmpty($refreshHash)) { '' } else { ',"refreshHash":"' + $refreshHash + '"' }
    Write-Output ('{"ok":true,"bytes":' + $size + ',"hash":"' + $hash + '"' + $emailPart + $refreshPart + '}')
  } finally {
    if ($bytes -ne $null) { [Array]::Clear($bytes, 0, $bytes.Length) }
    if ($blobCopy -ne [IntPtr]::Zero) { [System.Runtime.InteropServices.Marshal]::FreeHGlobal($blobCopy) }
    if ($ptr -ne [IntPtr]::Zero) { [AgyWinCred]::CredFree($ptr) }
  }
} elseif ($op -eq 'probe') {
  Write-Output '{"ok":true}'
} elseif ($op -eq 'read') {
  $ptr = [IntPtr]::Zero
  if ([AgyWinCred]::CredReadW($src, 1, 0, [ref]$ptr)) {
    [byte[]]$bytes = $null
    try {
      $c = [System.Runtime.InteropServices.Marshal]::PtrToStructure($ptr, [Type][AgyWinCred+CREDENTIAL])
      $size = [int]$c.CredentialBlobSize
      $bytes = New-Object byte[] $size
      if ($size -gt 0 -and $c.CredentialBlob -ne [IntPtr]::Zero) {
        [System.Runtime.InteropServices.Marshal]::Copy($c.CredentialBlob, $bytes, 0, $size)
      }
      $hash = [AgyWinCred]::ShortHash($bytes)
      $b64 = [Convert]::ToBase64String($bytes)
      Write-Output ('{"ok":true,"exists":true,"bytes":' + $size + ',"hash":"' + $hash + '","data":"' + $b64 + '"}')
    } finally {
      if ($bytes -ne $null) { [Array]::Clear($bytes, 0, $bytes.Length) }
      if ($ptr -ne [IntPtr]::Zero) { [AgyWinCred]::CredFree($ptr) }
    }
  } else {
    $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
    if ($err -eq 1168) {
      Write-Output '{"ok":true,"exists":false,"hash":"","data":""}'
    } else {
      Write-Output ('{"ok":false,"error":"read failed: ' + $err + '"}')
      exit 1
    }
  }
} elseif ($op -eq 'write') {
  $raw = [Console]::In.ReadToEnd().Trim()
  if ([string]::IsNullOrEmpty($raw)) {
    Write-Output '{"ok":false,"error":"empty payload"}'
    exit 1
  }
  [byte[]]$bytes = $null
  $blobCopy = [IntPtr]::Zero
  try {
    $bytes = [Convert]::FromBase64String($raw)
    $size = $bytes.Length
    if ($size -gt 0) {
      $blobCopy = [System.Runtime.InteropServices.Marshal]::AllocHGlobal($size)
      [System.Runtime.InteropServices.Marshal]::Copy($bytes, 0, $blobCopy, $size)
    }
    $hash = [AgyWinCred]::ShortHash($bytes)
    $next = New-Object AgyWinCred+CREDENTIAL
    $next.Flags = 0
    $next.Type = 1
    $next.TargetName = $dst
    $next.Comment = if ($dst.StartsWith('agy-powertools-secret:')) { 'Agy Powertools secret' } elseif ($dst.Contains(':ssh:')) { 'Agy Powertools SSH account backup' } else { 'Agy Powertools WSL account backup' }
    $next.CredentialBlobSize = [uint32]$size
    $next.CredentialBlob = $blobCopy
    $next.Persist = 2
    $next.AttributeCount = 0
    $next.Attributes = [IntPtr]::Zero
    $next.TargetAlias = $null
    $next.UserName = if ([string]::IsNullOrEmpty($dstUser)) { 'antigravity' } else { $dstUser }
    if (-not [AgyWinCred]::CredWriteW([ref]$next, 0)) {
      $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
      Write-Output ('{"ok":false,"error":"write failed: ' + $err + '"}')
      exit 1
    }
    Write-Output ('{"ok":true,"bytes":' + $size + ',"hash":"' + $hash + '"}')
  } finally {
    if ($bytes -ne $null) { [Array]::Clear($bytes, 0, $bytes.Length) }
    if ($blobCopy -ne [IntPtr]::Zero) { [System.Runtime.InteropServices.Marshal]::FreeHGlobal($blobCopy) }
  }
} elseif ($op -eq 'remove') {
  $ok = [AgyWinCred]::CredDeleteW($src, 1, 0)
  if (-not $ok) {
    $err = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
    if ($err -ne 1168) {
      Write-Output ('{"ok":false,"error":"delete failed: ' + $err + '"}')
      exit 1
    }
  }
  Write-Output '{"ok":true}'
} else {
  Write-Output '{"ok":false,"error":"unknown op"}'
  exit 1
}
`;

const WIN32_PROTECTED_ENVELOPE_SCRIPT = `${WIN32_POLICY_CHECK}
$inputBytes = $null
$outputBytes = $null
try {
  Add-Type -AssemblyName System.Security
  $inputBytes = [Convert]::FromBase64String([Console]::In.ReadToEnd().Trim())
  $entropy = [Text.Encoding]::UTF8.GetBytes($env:AGY_CRED_SRC)
  $scope = [Security.Cryptography.DataProtectionScope]::CurrentUser
  if ($env:AGY_CRED_OP -eq 'protect-envelope') {
    $outputBytes = [Security.Cryptography.ProtectedData]::Protect($inputBytes, $entropy, $scope)
  } else {
    $outputBytes = [Security.Cryptography.ProtectedData]::Unprotect($inputBytes, $entropy, $scope)
  }
  Write-Output ('{"ok":true,"data":"' + [Convert]::ToBase64String($outputBytes) + '"}')
} catch {
  if ($_.FullyQualifiedErrorId -match '^${WIN32_POLICY_ERROR_ID}(,|$)' -or
      ($_.CategoryInfo.Category -eq 'PermissionDenied' -and $_.CategoryInfo.Activity -eq 'Add-Type')) {
    Write-Output '{"ok":false,"reason":"${WIN32_POLICY_REASON}"}'
  } else {
    Write-Output '{"ok":false,"error":"${WIN32_DPAPI_ERROR}"}'
  }
  exit 1
} finally {
  if ($null -ne $inputBytes) { [Array]::Clear($inputBytes, 0, $inputBytes.Length) }
  if ($null -ne $outputBytes) { [Array]::Clear($outputBytes, 0, $outputBytes.Length) }
}
`;

function atomicWriteSecure(filePath, buffer) {
  atomicWriteFile(filePath, buffer, { mode: 0o600, dirMode: 0o700 });
}

export function buildMacKeychainReadScript({ service, account }) {
  return [
    "ObjC.import('Foundation');",
    "ObjC.import('Security');",
    "ObjC.import('stdlib');",
    "let step = 'init';",
    'try {',
    "  if (typeof ObjC.bindFunction === 'function') {",
    "    ObjC.bindFunction('SecKeychainSetUserInteractionAllowed', ['int', ['bool']]);",
    "    ObjC.bindFunction('SecItemCopyMatching', ['int', ['id', 'id*']]);",
    '  }',
    "  if (typeof $.SecKeychainSetUserInteractionAllowed === 'function') $.SecKeychainSetUserInteractionAllowed(false);",
    "  const isRef = v => Boolean(v) && (Object.prototype.toString.call(v) === '[object Ref]' || String(v) === '[object Ref]');",
    "  const toObj = v => (isRef(v) && typeof ObjC.castRefToObject === 'function' ? ObjC.castRefToObject(v) : v);",
    `  const service = $(${JSON.stringify(String(service || ''))});`,
    `  const account = $(${JSON.stringify(String(account || ''))});`,
    "  const kClass = toObj($.kSecClass) || $('class');",
    "  const kGenp = toObj($.kSecClassGenericPassword) || $('genp');",
    "  const kSvc = toObj($.kSecAttrService) || $('svce');",
    "  const kAcct = toObj($.kSecAttrAccount) || $('acct');",
    "  const kRetData = toObj($.kSecReturnData) || $('r_Data');",
    "  const kMatchLimit = toObj($.kSecMatchLimit) || $('m_Limit');",
    "  const kMatchOne = toObj($.kSecMatchLimitOne) || $('m_LimitOne');",
    '  const query = $.NSMutableDictionary.alloc.init;',
    '  query.setObjectForKey(kGenp, kClass);',
    '  query.setObjectForKey(service, kSvc);',
    '  query.setObjectForKey(account, kAcct);',
    '  query.setObjectForKey($.NSNumber.numberWithBool(true), kRetData);',
    '  query.setObjectForKey(kMatchOne, kMatchLimit);',
    "  step = 'copy-matching';",
    '  const outRef = Ref();',
    '  const status = $.SecItemCopyMatching(query, outRef);',
    '  if (status !== 0) { console.log(step + " OSStatus " + status); $.exit(1); }',
    '  const dataObj = toObj(outRef[0]);',
    '  if (!dataObj || (typeof dataObj.isNil === \'function\' && dataObj.isNil())) { console.log("empty data"); $.exit(1); }',
    '  const b64 = ObjC.unwrap(dataObj.base64EncodedStringWithOptions(0));',
    '  const outData = $(b64 + "\\n").dataUsingEncoding($.NSUTF8StringEncoding);',
    '  $.NSFileHandle.fileHandleWithStandardOutput.writeData(outData);',
    '} catch (e) {',
    '  console.log(step + " exception: " + e);',
    '  $.exit(1);',
    '}'
  ].join('\n') + '\n';
}

export function buildMacKeychainWriteScript({ service, account, dataBase64 }) {
  return [
    "ObjC.import('Foundation');",
    "ObjC.import('Security');",
    "ObjC.import('stdlib');",
    "let step = 'init';",
    'try {',
    "  if (typeof ObjC.bindFunction === 'function') {",
    "    ObjC.bindFunction('SecItemUpdate', ['int', ['id', 'id']]);",
    "    ObjC.bindFunction('SecItemAdd', ['int', ['id', 'void*']]);",
    "    ObjC.bindFunction('SecTrustedApplicationCreateFromPath', ['int', ['string', 'id*']]);",
    "    ObjC.bindFunction('SecAccessCreate', ['int', ['id', 'id', 'id*']]);",
    "    ObjC.bindFunction('SecAccessCopyMatchingACLList', ['id', ['id', 'id']]);",
    "    ObjC.bindFunction('SecACLSetContents', ['int', ['id', 'void*', 'id', 'int']]);",
    "    ObjC.bindFunction('SecACLCreateWithSimpleContents', ['int', ['id', 'void*', 'id', 'int', 'id*']]);",
    "    ObjC.bindFunction('SecACLUpdateAuthorizations', ['int', ['id', 'id']]);",
    "    ObjC.bindFunction('SecCopyErrorMessageString', ['id', ['int', 'void*']]);",
    '  }',
    "  const isRef = v => Boolean(v) && (Object.prototype.toString.call(v) === '[object Ref]' || String(v) === '[object Ref]');",
    "  const toObj = v => (isRef(v) && typeof ObjC.castRefToObject === 'function' ? ObjC.castRefToObject(v) : v);",
    `  const service = $(${JSON.stringify(String(service || ''))});`,
    `  const account = $(${JSON.stringify(String(account || ''))});`,
    `  const data = $.NSData.alloc.initWithBase64EncodedStringOptions($(${JSON.stringify(String(dataBase64 || ''))}), 0);`,
    '  if (!data || data.isNil()) { console.log("invalid base64 payload"); $.exit(1); }',
    "  step = 'constants';",
    "  const kClass = toObj($.kSecClass) || $('class');",
    "  const kGenp = toObj($.kSecClassGenericPassword) || $('genp');",
    "  const kSvc = toObj($.kSecAttrService) || $('svce');",
    "  const kAcct = toObj($.kSecAttrAccount) || $('acct');",
    "  const kVal = toObj($.kSecValueData) || $('v_Data');",
    '  const kAccess = toObj($.kSecAttrAccess);',
    '  const query = $.NSMutableDictionary.alloc.init;',
    '  query.setObjectForKey(kGenp, kClass);',
    '  query.setObjectForKey(service, kSvc);',
    '  query.setObjectForKey(account, kAcct);',
    '  const attrs = $.NSMutableDictionary.alloc.init;',
    '  attrs.setObjectForKey(data, kVal);',
    "  step = 'update';",
    '  let status = $.SecItemUpdate(query, attrs);',
    '  if (status === -25300) {',
    '    const addQuery = query.mutableCopy;',
    '    addQuery.setObjectForKey(data, kVal);',
    '    const list = $.NSMutableArray.alloc.init;',
    "    for (const path of ['/usr/bin/osascript', '/usr/bin/security']) {",
    "      step = path === '/usr/bin/security' ? 'trusted-security' : 'trusted-self';",
    '      const app = Ref();',
    '      status = $.SecTrustedApplicationCreateFromPath(path, app);',
    '      if (status !== 0) break;',
    '      list.addObject(toObj(app[0]));',
    '    }',
    '    if (status === 0) {',
    "      step = 'access';",
    '      const access = Ref();',
    '      status = $.SecAccessCreate(service, list, access);',
    '      if (status === 0) {',
    '        const accessObj = toObj(access[0]);',
    "        const kPart = toObj($.kSecACLAuthorizationPartitionID) || $('ACLAuthorizationPartitionID');",
    '        const partitionXml = $(\'<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>Partitions</key><array><string>apple-tool:</string><string>apple:</string><string>teamid:EQHXZ8M8AV</string></array></dict></plist>\');',
    '        const existingAcls = $.SecAccessCopyMatchingACLList(accessObj, kPart);',
    '        if (existingAcls && (!existingAcls.isNil || !existingAcls.isNil()) && existingAcls.count > 0) {',
    "          step = 'partition-update';",
    '          status = $.SecACLSetContents(existingAcls.objectAtIndex(0), null, partitionXml, 0);',
    '        } else {',
    "          step = 'partition-create';",
    '          const aclRef = Ref();',
    '          status = $.SecACLCreateWithSimpleContents(accessObj, null, partitionXml, 0, aclRef);',
    '          if (status === 0) {',
    "            step = 'partition-auth';",
    '            const auths = $.NSMutableArray.alloc.init;',
    '            auths.addObject(kPart);',
    '            status = $.SecACLUpdateAuthorizations(toObj(aclRef[0]), auths);',
    '          }',
    '        }',
    '        if (status === 0) {',
    '          if (!kAccess) { status = -50; }',
    '          else {',
    "            step = 'add';",
    '            addQuery.setObjectForKey(accessObj, kAccess);',
    '            status = $.SecItemAdd(addQuery, null);',
    "            if (status === -25299) { step = 'update-after-dup'; status = $.SecItemUpdate(query, attrs); }",
    '          }',
    '        }',
    '      }',
    '    }',
    '  }',
    '  if (status !== 0) {',
    "    const errRef = typeof $.SecCopyErrorMessageString === 'function' ? $.SecCopyErrorMessageString(status, null) : null;",
    '    const errObj = errRef ? toObj(errRef) : null;',
    "    const msg = errObj ? (typeof ObjC.unwrap === 'function' ? ObjC.unwrap(errObj) : String(errObj)) : '';",
    '    console.log(step + " OSStatus " + status + (msg ? ": " + msg : ""));',
    '    $.exit(1);',
    '  }',
    '} catch (e) {',
    '  console.log(step + " exception: " + e);',
    '  $.exit(1);',
    '}'
  ].join('\n') + '\n';
}

export function createCredentialVault({
  platform = process.platform,
  env = process.env,
  home = homedir(),
  wsl,
  wslDistro,
  wslInteropEnabled,
  wslVaultDir = join(home, '.gemini', 'antigravity', 'plugin_data', 'agy-powertools', 'wsl-vault'),
  sshEnvelopeDir = join(home, '.gemini', 'antigravity', 'plugin_data', 'agy-powertools', 'ssh-vault'),
  runSpawn = spawnSync,
  logError = message => console.error(message)
} = {}) {
  const wslMode = typeof wsl === 'boolean' ? wsl : isWslEnvironment({ platform, env });
  const distro = wslMode ? (wslDistro || wslDistroName({ env })) : '';
  const initialWslInterop = wslMode
    ? (typeof wslInteropEnabled === 'boolean' ? wslInteropEnabled : (runSpawn === spawnSync ? isWslInteropEnabled() : true))
    : true;
  let localWslVaultActive = wslMode && !initialWslInterop;
  const supported = platform === 'win32' || platform === 'darwin' || platform === 'linux';
  const resolveBackend = () => platform === 'win32'
    ? 'win32-credman'
    : platform === 'darwin'
      ? 'darwin-keychain'
      : wslMode
        ? (localWslVaultActive ? 'wsl-local-vault' : 'wsl-wincred')
        : platform === 'linux'
          ? 'linux-secret-service'
          : 'unsupported';

  const wslActiveTokenPath = join(home, '.gemini', 'jetski-standalone-oauth-token');
  const wslActiveScopePath = join(env?.XDG_CONFIG_HOME || join(home, '.config'), 'antigravity', 'credential-user-scope');
  let probeCache = null;

  const LOCAL_VAULT_MAGIC = Buffer.from('AGYV1\0', 'ascii');
  const LOCAL_VAULT_KEY_BYTES = 32;
  const LOCAL_VAULT_IV_BYTES = 12;
  const LOCAL_VAULT_TAG_BYTES = 16;
  const LOCAL_VAULT_HEADER_BYTES = LOCAL_VAULT_MAGIC.length + LOCAL_VAULT_IV_BYTES + LOCAL_VAULT_TAG_BYTES;

  function ensureLocalVaultDir() {
    mkdirSync(wslVaultDir, { recursive: true, mode: 0o700 });
    const st = lstatSync(wslVaultDir);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error('WSL 本地凭据目录无效');
    }
    try { chmodSync(wslVaultDir, 0o700); } catch {}
  }

  function loadOrCreateLocalVaultKey() {
    ensureLocalVaultDir();
    const keyPath = join(wslVaultDir, '.master.key');
    const readKey = () => {
      const st = lstatSync(keyPath);
      if (st.isSymbolicLink() || !st.isFile() || st.size !== LOCAL_VAULT_KEY_BYTES) {
        throw new Error('WSL 本地凭据密钥文件无效');
      }
      return readFileSync(keyPath);
    };
    if (existsSync(keyPath)) return readKey();
    const freshKey = randomBytes(LOCAL_VAULT_KEY_BYTES);
    let fd;
    let created = false;
    try {
      fd = openSync(keyPath, 'wx', 0o600);
      created = true;
      let offset = 0;
      while (offset < freshKey.length) {
        offset += writeSync(fd, freshKey, offset, freshKey.length - offset);
      }
      return freshKey;
    } catch (error) {
      freshKey.fill(0);
      if (created) {
        try { closeSync(fd); } catch {}
        fd = undefined;
        try { rmSync(keyPath, { force: true }); } catch {}
      }
      if (error?.code === 'EEXIST') return readKey();
      throw error;
    } finally {
      if (fd !== undefined) {
        try { closeSync(fd); } catch {}
      }
    }
  }

  function localVaultEntryPath(target) {
    const digest = createHash('sha256').update(String(target), 'utf8').digest('hex');
    return join(wslVaultDir, `${digest}.enc`);
  }

  function localVaultEncrypt(target, plainBuf) {
    const key = loadOrCreateLocalVaultKey();
    try {
      const iv = randomBytes(LOCAL_VAULT_IV_BYTES);
      const cipher = createCipheriv('aes-256-gcm', key, iv);
      cipher.setAAD(Buffer.from(String(target), 'utf8'));
      const ct = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
      const tag = cipher.getAuthTag();
      return Buffer.concat([LOCAL_VAULT_MAGIC, iv, tag, ct]);
    } finally {
      key.fill(0);
    }
  }

  function localVaultDecrypt(target, payload) {
    if (!Buffer.isBuffer(payload) || payload.length < LOCAL_VAULT_HEADER_BYTES || !payload.subarray(0, LOCAL_VAULT_MAGIC.length).equals(LOCAL_VAULT_MAGIC)) {
      throw new Error('WSL 本地加密凭据格式无效');
    }
    const key = loadOrCreateLocalVaultKey();
    try {
      const ivStart = LOCAL_VAULT_MAGIC.length;
      const tagStart = ivStart + LOCAL_VAULT_IV_BYTES;
      const ctStart = tagStart + LOCAL_VAULT_TAG_BYTES;
      const iv = payload.subarray(ivStart, tagStart);
      const tag = payload.subarray(tagStart, ctStart);
      const ct = payload.subarray(ctStart);
      const decipher = createDecipheriv('aes-256-gcm', key, iv);
      decipher.setAAD(Buffer.from(String(target), 'utf8'));
      decipher.setAuthTag(tag);
      return Buffer.concat([decipher.update(ct), decipher.final()]);
    } finally {
      key.fill(0);
    }
  }

  function localVaultHas(target) {
    try {
      const st = lstatSync(localVaultEntryPath(target));
      return !st.isSymbolicLink() && st.isFile() && st.size >= LOCAL_VAULT_HEADER_BYTES && st.size <= MAX_PROTECTED_SSH_ENVELOPE_BYTES;
    } catch {
      return false;
    }
  }

  function localVaultReadPlain(target) {
    const path = localVaultEntryPath(target);
    let st;
    try {
      st = lstatSync(path);
    } catch (error) {
      if (error?.code === 'ENOENT') return { ok: true, exists: false, buf: null };
      return { ok: false, exists: false, buf: null, error: error?.message || '读取 WSL 本地凭据失败' };
    }
    if (st.isSymbolicLink() || !st.isFile() || st.size < LOCAL_VAULT_HEADER_BYTES || st.size > MAX_PROTECTED_SSH_ENVELOPE_BYTES) {
      return { ok: false, exists: false, buf: null, error: 'WSL 本地凭据备份文件无效' };
    }
    try {
      const raw = readFileSync(path);
      const buf = localVaultDecrypt(target, raw);
      return { ok: true, exists: true, buf };
    } catch (error) {
      return { ok: false, exists: false, buf: null, error: error?.message || '解密 WSL 本地凭据失败' };
    }
  }

  function runLocalWslVault(op, src, dst = '', _userName = '', input = undefined, expectedEmail = '', expectedHash = '') {
    try {
      if (op === 'probe') {
        const key = loadOrCreateLocalVaultKey();
        key.fill(0);
        return { unavailable: false, parsed: { ok: true } };
      }
      if (op === 'has') {
        return { unavailable: false, parsed: { ok: true, exists: localVaultHas(src) } };
      }
      if (op === 'inspect') {
        const res = localVaultReadPlain(src);
        if (!res.ok) return { unavailable: false, parsed: { ok: false, error: res.error } };
        if (!res.exists || !res.buf) return { unavailable: false, parsed: { ok: true, exists: false, hash: '' } };
        try {
          const hash = shortHash(res.buf);
          const { email, refreshHash } = extractCredentialMeta(res.buf);
          return {
            unavailable: false,
            parsed: { ok: true, exists: true, hash, ...(email ? { email } : {}), ...(refreshHash ? { refreshHash } : {}) }
          };
        } finally {
          res.buf.fill(0);
        }
      }
      if (op === 'read') {
        const res = localVaultReadPlain(src);
        if (!res.ok) return { unavailable: false, parsed: { ok: false, error: res.error } };
        if (!res.exists || !res.buf) return { unavailable: false, parsed: { ok: true, exists: false, bytes: 0, hash: '', data: '' } };
        try {
          return {
            unavailable: false,
            parsed: {
              ok: true,
              exists: true,
              bytes: res.buf.length,
              hash: shortHash(res.buf),
              data: res.buf.toString('base64')
            }
          };
        } finally {
          res.buf.fill(0);
        }
      }
      if (op === 'write') {
        const plain = Buffer.from(String(input || ''), 'base64');
        if (!plain.length) return { unavailable: false, parsed: { ok: false, error: '凭据内容不能为空' } };
        try {
          const encrypted = localVaultEncrypt(dst, plain);
          if (encrypted.length > MAX_PROTECTED_SSH_ENVELOPE_BYTES) {
            return { unavailable: false, parsed: { ok: false, error: '凭据内容超出大小限制' } };
          }
          atomicWriteSecure(localVaultEntryPath(dst), encrypted);
          return {
            unavailable: false,
            parsed: { ok: true, bytes: plain.length, hash: shortHash(plain) }
          };
        } finally {
          plain.fill(0);
        }
      }
      if (op === 'copy') {
        const res = localVaultReadPlain(src);
        if (!res.ok) return { unavailable: false, parsed: { ok: false, error: res.error } };
        if (!res.exists || !res.buf) return { unavailable: false, parsed: { ok: false, error: '本地凭据库中未找到该账号备份' } };
        try {
          const normalizedExpected = normalizeEmail(expectedEmail);
          const normalizedExpectedHash = String(expectedHash || '').trim().toUpperCase();
          const { email, refreshHash } = extractCredentialMeta(res.buf);
          if (normalizedExpected && email !== normalizedExpected) {
            return { unavailable: false, parsed: mismatchResult(email, normalizedExpected) };
          }
          const hash = shortHash(res.buf);
          if (normalizedExpectedHash && hash !== normalizedExpectedHash) {
            return { unavailable: false, parsed: { ok: false, error: 'credential changed since inspection' } };
          }
          const encrypted = localVaultEncrypt(dst, res.buf);
          atomicWriteSecure(localVaultEntryPath(dst), encrypted);
          return {
            unavailable: false,
            parsed: {
              ok: true,
              bytes: res.buf.length,
              hash,
              ...(email ? { email } : {}),
              ...(refreshHash ? { refreshHash } : {})
            }
          };
        } finally {
          res.buf.fill(0);
        }
      }
      if (op === 'remove') {
        rmSync(localVaultEntryPath(src), { force: true });
        return { unavailable: false, parsed: { ok: true } };
      }
      if (op === 'protect-envelope') {
        const plain = Buffer.from(String(input || ''), 'base64');
        if (!plain.length) return { unavailable: false, parsed: { ok: false, error: '凭据内容不能为空' } };
        try {
          const encrypted = localVaultEncrypt(src, plain);
          if (encrypted.length > MAX_PROTECTED_SSH_ENVELOPE_BYTES) {
            return { unavailable: false, parsed: { ok: false, error: '凭据内容超出大小限制' } };
          }
          return { unavailable: false, parsed: { ok: true, data: encrypted.toString('base64') } };
        } finally {
          plain.fill(0);
        }
      }
      if (op === 'unprotect-envelope') {
        const payload = Buffer.from(String(input || ''), 'base64');
        let plain;
        try {
          plain = localVaultDecrypt(src, payload);
        } catch (decryptError) {
          return { unavailable: false, parsed: { ok: false, error: decryptError?.message || '解密 WSL 本地凭据失败' } };
        }
        try {
          return { unavailable: false, parsed: { ok: true, data: plain.toString('base64') } };
        } finally {
          plain.fill(0);
        }
      }
      return { unavailable: false, parsed: { ok: false, error: 'unknown op' } };
    } catch (error) {
      const msg = error?.message || 'WSL 本地加密凭据操作失败';
      logError(`[credential-vault] WSL local ${op} failed: ${msg}`);
      return { unavailable: true, parsed: { ok: false, error: msg } };
    }
  }

  function runWin32Raw(op, src, dst = '', userName = '', input = undefined, expectedEmail = '', expectedHash = '') {
    if (wslMode && localWslVaultActive) {
      return runLocalWslVault(op, src, dst, userName, input, expectedEmail, expectedHash);
    }
    const normalizedExpected = normalizeEmail(expectedEmail);
    const normalizedExpectedHash = String(expectedHash || '').trim().toUpperCase();
    const baseEnv = {
      ...env,
      AGY_CRED_OP: op,
      AGY_CRED_SRC: src,
      AGY_CRED_DST: dst,
      AGY_CRED_USER: userName,
      AGY_CRED_EXPECTED_EMAIL: normalizedExpected,
      AGY_CRED_EXPECTED_HASH: normalizedExpectedHash
    };
    const wslKeys = ['AGY_CRED_OP', 'AGY_CRED_SRC', 'AGY_CRED_DST', 'AGY_CRED_USER', 'AGY_CRED_EXPECTED_EMAIL', 'AGY_CRED_EXPECTED_HASH'];
    const finalEnv = wslMode
      ? appendWslEnv(baseEnv, wslKeys)
      : baseEnv;
    const opts = {
      encoding: 'utf8',
      windowsHide: true,
      timeout: 12000,
      env: finalEnv
    };
    if (input !== undefined) {
      opts.input = input;
      opts.stdio = ['pipe', 'pipe', 'pipe'];
    } else if (wslMode) {
      opts.stdio = ['ignore', 'pipe', 'pipe'];
    }
    const result = runSpawn(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command',
        op === 'protect-envelope' || op === 'unprotect-envelope' ? WIN32_PROTECTED_ENVELOPE_SCRIPT : WIN32_SCRIPT
      ],
      opts
    );
    if (wslMode && wslInteropEnabled !== true && (result.error?.code === 'ENOENT' || result.error?.code === 'ENOEXEC')) {
      localWslVaultActive = true;
      probeCache = null;
      return runLocalWslVault(op, src, dst, userName, input, expectedEmail, expectedHash);
    }
    const line = String(result.stdout || '').trim().split(/\r?\n/).filter(Boolean).at(-1) || '';
    let parsed;
    try { parsed = JSON.parse(line); } catch {}
    if (result.status === 0 && parsed?.ok) return { parsed, unavailable: false };

    const stderr = String(result.stderr || '');
    if (parsed?.reason === WIN32_POLICY_REASON || WIN32_POLICY_STDERR_RE.test(stderr) || WIN32_ADD_TYPE_DENIED_RE.test(stderr)) {
      logError(`[credential-vault] Windows ${op} failed (${WIN32_POLICY_REASON}): ${WIN32_POLICY_ERROR}`);
      return { unavailable: true, parsed: { ok: false, reason: WIN32_POLICY_REASON, error: WIN32_POLICY_ERROR } };
    }
    if (parsed?.mismatch) {
      const actualEmail = normalizeEmail(parsed.actualEmail);
      const expected = normalizeEmail(parsed.expectedEmail || normalizedExpected);
      return {
        unavailable: false,
        parsed: expected
          ? mismatchResult(actualEmail, expected)
          : { ok: false, mismatch: true, actualEmail, expectedEmail: expected, error: '凭据所属账号不一致，已跳过写入' }
      };
    }
    const unavailable = Boolean(result.error) || parsed?.ok !== false;
    const error = typeof parsed?.error === 'string' && (WIN32_NATIVE_ERROR_RE.test(parsed.error) ||
      [WIN32_DPAPI_ERROR, 'credential changed since inspection', 'empty payload', 'unknown op'].includes(parsed.error))
      ? parsed.error
      : unavailable ? '无法运行 Windows PowerShell 凭据操作' : 'Windows 凭据操作失败';
    logError(`[credential-vault] Windows ${op} failed: ${error}`);
    return { unavailable, parsed: { ok: false, error } };
  }

  function runWin32(op, src, dst = '', userName = '', input = undefined, expectedEmail = '', expectedHash = '') {
    return runWin32Raw(op, src, dst, userName, input, expectedEmail, expectedHash).parsed;
  }

  function readWslActiveEnvelope() {
    if (!existsSync(wslActiveTokenPath)) {
      return { ok: false, exists: false, error: '未检测到 WSL2 登录凭据文件（~/.gemini/jetski-standalone-oauth-token），请先完成登录' };
    }
    let tokenBuf = null;
    let scopeBuf = null;
    try {
      tokenBuf = readFileSync(wslActiveTokenPath);
      if (!tokenBuf.length) {
        return { ok: false, exists: false, error: 'WSL2 登录凭据文件为空，请重新登录' };
      }
      const { email, refreshHash } = extractCredentialMeta(tokenBuf);
      if (existsSync(wslActiveScopePath)) {
        scopeBuf = readFileSync(wslActiveScopePath);
      }
      const envelopeBuf = Buffer.from(JSON.stringify({
        v: 1,
        token: tokenBuf.toString('base64'),
        scope: scopeBuf ? scopeBuf.toString('base64') : null
      }), 'utf8');
      const hash = shortHash(envelopeBuf);
      return { ok: true, exists: true, envelopeBuf, hash, email, refreshHash };
    } catch (error) {
      return { ok: false, exists: false, error: error?.message || '读取 WSL2 登录凭据文件失败' };
    } finally {
      tokenBuf?.fill(0);
      scopeBuf?.fill(0);
    }
  }

  function writeWslActiveEnvelope(envelopeBuf) {
    let tokenBuf = null;
    let scopeBuf = null;
    try {
      const parsed = JSON.parse(envelopeBuf.toString('utf8'));
      if (!parsed || typeof parsed.token !== 'string' || !parsed.token) {
        return { ok: false, error: 'WSL2 凭据备份格式无效，请重新添加该账号' };
      }
      tokenBuf = Buffer.from(parsed.token, 'base64');
      if (!tokenBuf.length) return { ok: false, error: 'WSL2 凭据备份为空，请重新添加该账号' };
      atomicWriteSecure(wslActiveTokenPath, tokenBuf);
      if (typeof parsed.scope === 'string') {
        scopeBuf = Buffer.from(parsed.scope, 'base64');
        atomicWriteSecure(wslActiveScopePath, scopeBuf);
      }
      return { ok: true };
    } catch (error) {
      return { ok: false, error: error?.message || '写入 WSL2 登录凭据文件失败' };
    } finally {
      tokenBuf?.fill(0);
      scopeBuf?.fill(0);
    }
  }

  function probe({ force = false } = {}) {
    if (probeCache && !force) return probeCache;
    if (!supported) {
      probeCache = { supported: false, backend: resolveBackend(), reason: '当前系统不支持凭据库操作' };
      return probeCache;
    }
    if (platform === 'darwin') {
      probeCache = { supported: true, backend: resolveBackend(), reason: '' };
      return probeCache;
    }
    if (platform === 'win32' || wslMode) {
      const res = runWin32('probe', '');
      const currentBackend = resolveBackend();
      probeCache = res?.ok
        ? { supported: true, backend: currentBackend, reason: '' }
        : { supported: false, backend: currentBackend, reason: res?.error || '无法访问 Windows 凭据管理器' };
      return probeCache;
    }
    const res = runSpawn('secret-tool', ['--version'], {
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 3000
    });
    if (res?.error?.code === 'ENOENT') {
      probeCache = { supported: false, backend: resolveBackend(), reason: '未安装 secret-tool（libsecret-tools），当前 Linux 环境不支持系统密钥环' };
      return probeCache;
    }
    if (!env?.DBUS_SESSION_BUS_ADDRESS && !env?.DISPLAY && !env?.WAYLAND_DISPLAY) {
      probeCache = { supported: false, backend: resolveBackend(), reason: '未检测到桌面密钥环服务（Linux Secret Service 不可用）' };
      return probeCache;
    }
    probeCache = { supported: true, backend: resolveBackend(), reason: '' };
    return probeCache;
  }

  function targetFor(accountId) {
    return vaultTargetFor(accountId, { wslDistro: distro });
  }

  function readMacSecret(service, account, { preferJxa = false } = {}) {
    const readViaJxa = () => {
      const script = buildMacKeychainReadScript({ service, account });
      const res = runSpawn('/usr/bin/osascript', ['-l', 'JavaScript'], {
        input: script,
        stdio: ['pipe', 'pipe', 'pipe'],
        timeout: 8000
      });
      if (res.status !== 0 || !res.stdout) return null;
      const b64 = Buffer.from(res.stdout).toString('utf8').trim();
      if (!b64) return null;
      try {
        return Buffer.from(b64, 'base64').toString('utf8');
      } catch {
        return null;
      }
    };
    const readViaSecurity = () => {
      const res = runSpawn('/usr/bin/security', ['find-generic-password', '-s', service, '-a', account, '-w'], {
        timeout: 8000
      });
      if (res.status !== 0 || !res.stdout) return null;
      return Buffer.from(res.stdout).toString('utf8').replace(/[\r\n]+$/, '');
    };
    if (preferJxa) {
      const fromJxa = readViaJxa();
      if (fromJxa !== null) return fromJxa;
      return readViaSecurity();
    }
    const fromSec = readViaSecurity();
    if (fromSec !== null) return fromSec;
    return readViaJxa();
  }

  function isMacVaultUnavailable(res) {
    if (!res) return false;
    if (res.error) return true;
    const text = `${String(res.stderr || '')} ${String(res.stdout || '')}`;
    return MAC_UNAVAILABLE_RE.test(text);
  }

  function isLinuxVaultUnavailable(res) {
    if (!res) return false;
    if (res.error) return true;
    return LINUX_UNAVAILABLE_RE.test(String(res.stderr || ''));
  }

  function writeMacSecret(service, account, secretText) {
    const buf = Buffer.from(secretText, 'utf8');
    const cmdPrefix = `add-generic-password -U -s ${JSON.stringify(service)} -a ${JSON.stringify(account)} -X `;
    const hexCmdBytes = Buffer.byteLength(cmdPrefix, 'utf8') + buf.length * 2 + 1;
    const singleQuoteSafe = /^[\x20-\x7e]+$/.test(secretText) && !secretText.includes("'");
    const rawCmd = singleQuoteSafe
      ? `add-generic-password -U -s ${JSON.stringify(service)} -a ${JSON.stringify(account)} -w '${secretText}'\n`
      : '';
    let writeRes;
    if (hexCmdBytes < 3800) {
      const hex = buf.toString('hex');
      buf.fill(0);
      writeRes = runSpawn('/usr/bin/security', ['-i'], {
        input: `${cmdPrefix}${hex}\n`,
        stdio: ['pipe', 'ignore', 'pipe'],
        timeout: 8000
      });
    } else if (rawCmd && Buffer.byteLength(rawCmd, 'utf8') < 3800) {
      // Issue #75: printable ASCII JSON up to ~3.7 KB fits directly in `/usr/bin/security -i`
      // without 2x hex expansion, preserving native `/usr/bin/security` ACLs and keeping argv clean.
      buf.fill(0);
      writeRes = runSpawn('/usr/bin/security', ['-i'], {
        input: rawCmd,
        stdio: ['pipe', 'ignore', 'pipe'],
        timeout: 8000
      });
    } else {
      // Issue #75: payloads exceeding `/usr/bin/security -i`'s 4096-byte interactive line buffer
      // write via Security.framework over JXA stdin so secrets never appear in argv.
      const b64 = buf.toString('base64');
      buf.fill(0);
      const script = buildMacKeychainWriteScript({ service, account, dataBase64: b64 });
      writeRes = runSpawn('/usr/bin/osascript', ['-l', 'JavaScript'], {
        input: script,
        stdio: ['pipe', 'ignore', 'pipe'],
        timeout: 8000
      });
    }
    if (writeRes.status !== 0) {
      return {
        ok: false,
        unavailable: isMacVaultUnavailable(writeRes),
        error: String(writeRes.stderr || writeRes.error?.message || '').trim() || '写入钥匙串失败'
      };
    }
    return { ok: true, unavailable: false };
  }

  function inspect(target) {
    if (!supported) return { exists: false, hash: '' };
    if (SSH_ENVELOPE_TARGET_RE.test(target)) {
      const { ok, exists, hash = '', email, refreshHash, reason, error } = readTargetEnvelope(target);
      return {
        exists: Boolean(ok && exists),
        hash,
        ...(!ok && (platform === 'win32' || wslMode) ? { unavailable: true, error, ...(reason ? { reason } : {}) } : {}),
        ...(email ? { email } : {}),
        ...(refreshHash ? { refreshHash } : {})
      };
    }
    if (wslMode && target === ACTIVE_TARGET) {
      const envRes = readWslActiveEnvelope();
      if (!envRes.ok) return { exists: false, hash: '' };
      const hash = envRes.hash;
      const email = normalizeEmail(envRes.email);
      const refreshHash = normalizeRefreshHash(envRes.refreshHash);
      envRes.envelopeBuf.fill(0);
      return { exists: true, hash, ...(email ? { email } : {}), ...(refreshHash ? { refreshHash } : {}) };
    }
    if (platform === 'win32' || wslMode) {
      const res = runWin32('inspect', target);
      if (!res.ok) return { exists: false, hash: '', unavailable: true, error: res.error, ...(res.reason ? { reason: res.reason } : {}) };
      const email = normalizeEmail(res.email);
      const refreshHash = normalizeRefreshHash(res.refreshHash);
      return {
        exists: Boolean(res.exists),
        hash: typeof res.hash === 'string' ? res.hash : '',
        ...(email ? { email } : {}),
        ...(refreshHash ? { refreshHash } : {})
      };
    }
    const { service, account } = splitPosixTarget(target);
    if (platform === 'darwin') {
      const secret = readMacSecret(service, account, { preferJxa: service === VAULT_SERVICE || service === SSH_VAULT_SERVICE });
      if (secret === null) return { exists: false, hash: '' };
      const buf = Buffer.from(secret, 'utf8');
      const hash = shortHash(buf);
      const { email, refreshHash } = extractCredentialMeta(buf);
      buf.fill(0);
      return { exists: true, hash, ...(email ? { email } : {}), ...(refreshHash ? { refreshHash } : {}) };
    }
    const res = runSpawn('secret-tool', ['lookup', 'service', service, 'username', account], {
      timeout: 8000
    });
    if (res.status !== 0 || !res.stdout) return { exists: false, hash: '' };
    const buf = Buffer.from(res.stdout);
    const hash = shortHash(buf);
    const { email, refreshHash } = extractCredentialMeta(buf);
    buf.fill(0);
    return { exists: true, hash, ...(email ? { email } : {}), ...(refreshHash ? { refreshHash } : {}) };
  }

  function has(target) {
    if (!supported) return false;
    if ((platform === 'win32' || wslMode) && SSH_ENVELOPE_TARGET_RE.test(target)) {
      try {
        const entry = lstatSync(protectedSshEnvelopePath(target));
        return entry.isFile() && entry.size > 0 && entry.size <= MAX_PROTECTED_SSH_ENVELOPE_BYTES;
      } catch (error) {
        if (error?.code !== 'ENOENT') return false;
      }
    }
    if (wslMode) {
      if (target === ACTIVE_TARGET) return existsSync(wslActiveTokenPath);
      return Boolean(runWin32('has', target).exists);
    }
    if (platform === 'win32') return Boolean(runWin32('has', target).exists);
    const { service, account } = splitPosixTarget(target);
    if (platform === 'darwin') {
      const res = runSpawn('/usr/bin/security', ['find-generic-password', '-s', service, '-a', account], {
        stdio: 'ignore',
        timeout: 8000
      });
      return res.status === 0;
    }
    const res = runSpawn('secret-tool', ['lookup', 'service', service, 'username', account], {
      stdio: ['ignore', 'ignore', 'ignore'],
      timeout: 8000
    });
    return res.status === 0;
  }

  function copy(fromTarget, toTarget, { userName = '', expectedEmail = '', expectedHash = '' } = {}) {
    if (!supported) return { ok: false, error: '当前系统不支持凭据库操作' };
    const normalizedExpected = normalizeEmail(expectedEmail);
    if (expectedEmail && !normalizedExpected) return { ok: false, error: '目标账号邮箱无效' };
    const normalizedExpectedHash = String(expectedHash || '').trim().toUpperCase();
    if (wslMode) {
      if (fromTarget === ACTIVE_TARGET) {
        const active = readWslActiveEnvelope();
        if (!active.ok) return { ok: false, error: active.error };
        const email = normalizeEmail(active.email);
        const refreshHash = normalizeRefreshHash(active.refreshHash);
        if (normalizedExpected && email !== normalizedExpected) {
          active.envelopeBuf.fill(0);
          return mismatchResult(email, normalizedExpected);
        }
        if (normalizedExpectedHash && String(active.hash || '').toUpperCase() !== normalizedExpectedHash) {
          active.envelopeBuf.fill(0);
          return { ok: false, error: 'credential changed since inspection' };
        }
        const b64 = active.envelopeBuf.toString('base64');
        active.envelopeBuf.fill(0);
        const written = runWin32('write', '', toTarget, userName || ACTIVE_USERNAME, b64);
        if (!written.ok) return written;
        return {
          ok: true,
          bytes: written.bytes,
          hash: active.hash || written.hash || '',
          ...(email ? { email } : {}),
          ...(refreshHash ? { refreshHash } : {})
        };
      }
      if (toTarget === ACTIVE_TARGET) {
        const readRes = runWin32('read', fromTarget);
        if (!readRes.ok) return readRes;
        if (!readRes.exists || !readRes.data) return { ok: false, error: 'Windows 凭据管理器中未找到该账号备份' };
        const envelopeBuf = Buffer.from(readRes.data, 'base64');
        const { email, refreshHash } = extractCredentialMeta(envelopeBuf);
        if (normalizedExpected && email !== normalizedExpected) {
          envelopeBuf.fill(0);
          return mismatchResult(email, normalizedExpected);
        }
        const hash = shortHash(envelopeBuf);
        if (normalizedExpectedHash && hash !== normalizedExpectedHash) {
          envelopeBuf.fill(0);
          return { ok: false, error: 'credential changed since inspection' };
        }
        const wrote = writeWslActiveEnvelope(envelopeBuf);
        envelopeBuf.fill(0);
        if (!wrote.ok) return wrote;
        return {
          ok: true,
          bytes: readRes.bytes,
          hash,
          ...(email ? { email } : {}),
          ...(refreshHash ? { refreshHash } : {})
        };
      }
      return runWin32('copy', fromTarget, toTarget, userName, undefined, normalizedExpected, normalizedExpectedHash);
    }
    if (platform === 'win32') return runWin32('copy', fromTarget, toTarget, userName, undefined, normalizedExpected, normalizedExpectedHash);
    const src = splitPosixTarget(fromTarget);
    const dst = splitPosixTarget(toTarget);
    if (platform === 'darwin') {
      const secret = readMacSecret(src.service, src.account, { preferJxa: src.service === VAULT_SERVICE });
      if (secret === null) {
        return { ok: false, error: '未能读取当前凭据' };
      }
      const buf = Buffer.from(secret, 'utf8');
      const { email, refreshHash } = extractCredentialMeta(buf);
      if (normalizedExpected && email !== normalizedExpected) {
        buf.fill(0);
        return mismatchResult(email, normalizedExpected);
      }
      const hash = shortHash(buf);
      if (normalizedExpectedHash && hash !== normalizedExpectedHash) {
        buf.fill(0);
        return { ok: false, error: 'credential changed since inspection' };
      }
      buf.fill(0);
      const macWrite = writeMacSecret(dst.service, dst.account, secret);
      if (!macWrite.ok) {
        return { ok: false, error: macWrite.error || '写入钥匙串失败' };
      }
      return {
        ok: true,
        bytes: Buffer.byteLength(secret, 'utf8'),
        hash,
        ...(email ? { email } : {}),
        ...(refreshHash ? { refreshHash } : {})
      };
    }
    const readRes = runSpawn('secret-tool', ['lookup', 'service', src.service, 'username', src.account], {
      timeout: 8000
    });
    if (readRes.error?.code === 'ENOENT') {
      return { ok: false, error: '未安装 secret-tool（libsecret-tools），当前 Linux 环境不支持系统密钥环' };
    }
    if (readRes.status !== 0 || !readRes.stdout) {
      return { ok: false, error: String(readRes.stderr || '').trim() || '未能读取当前凭据（系统密钥环不可用或未登录）' };
    }
    const buf = Buffer.from(readRes.stdout);
    const { email, refreshHash } = extractCredentialMeta(buf);
    if (normalizedExpected && email !== normalizedExpected) {
      buf.fill(0);
      return mismatchResult(email, normalizedExpected);
    }
    const hash = shortHash(buf);
    if (normalizedExpectedHash && hash !== normalizedExpectedHash) {
      buf.fill(0);
      return { ok: false, error: 'credential changed since inspection' };
    }
    const writeRes = runSpawn('secret-tool', ['store', '--label=Agy Powertools', 'service', dst.service, 'username', dst.account], {
      input: buf,
      stdio: ['pipe', 'ignore', 'pipe'],
      timeout: 8000
    });
    buf.fill(0);
    if (writeRes.status !== 0) {
      return { ok: false, error: String(writeRes.stderr || '').trim() || '写入密钥环失败' };
    }
    return {
      ok: true,
      bytes: readRes.stdout.length,
      hash,
      ...(email ? { email } : {}),
      ...(refreshHash ? { refreshHash } : {})
    };
  }

  function remove(target) {
    if (!supported) return { ok: false, error: '当前系统不支持凭据库操作' };
    if (platform === 'win32' || wslMode) {
      const removed = runWin32('remove', target);
      if (SSH_ENVELOPE_TARGET_RE.test(target)) {
        try {
          rmSync(protectedSshEnvelopePath(target), { force: true });
        } catch {
          return { ok: false, error: [removed.error, '无法移除加密的 SSH 凭据备份'].filter(Boolean).join('。') };
        }
      }
      return removed;
    }
    const { service, account } = splitPosixTarget(target);
    if (platform === 'darwin') {
      const res = runSpawn('/usr/bin/security', ['delete-generic-password', '-s', service, '-a', account], {
        stdio: 'ignore',
        timeout: 8000
      });
      return { ok: res.status === 0 || res.status === 44 };
    }
    const res = runSpawn('secret-tool', ['clear', 'service', service, 'username', account], {
      stdio: 'ignore',
      timeout: 8000
    });
    return { ok: res.status === 0 };
  }

  function resolveSecretTarget(scopeKey) {
    try {
      return { ok: true, target: secretTargetFor(scopeKey, { wslDistro: distro }) };
    } catch (error) {
      return { ok: false, error: error?.message || '凭据标识无效' };
    }
  }

  function hasLinuxDesktopKeyringEnv() {
    return Boolean(env?.DBUS_SESSION_BUS_ADDRESS || env?.DISPLAY || env?.WAYLAND_DISPLAY);
  }

  function readSecret(scopeKey) {
    if (!supported) {
      return { ok: false, exists: false, value: '', available: false, reason: 'vault-unavailable', error: '当前系统不支持凭据库操作' };
    }
    const targetRes = resolveSecretTarget(scopeKey);
    if (!targetRes.ok) {
      return { ok: false, exists: false, value: '', available: true, reason: 'invalid-scope', error: targetRes.error };
    }
    const target = targetRes.target;
    if (platform === 'win32' || wslMode) {
      const { parsed, unavailable } = runWin32Raw('read', target);
      if (unavailable) {
        return { ok: false, exists: false, value: '', available: false, reason: parsed?.reason || 'vault-unavailable', error: parsed?.error || '系统凭据管理器不可用' };
      }
      if (!parsed?.ok) {
        return { ok: false, exists: false, value: '', available: true, reason: 'read-failed', error: parsed?.error || '读取系统凭据失败' };
      }
      if (!parsed.exists || !parsed.data) {
        return { ok: true, exists: false, value: '', available: true, reason: '' };
      }
      const buf = Buffer.from(parsed.data, 'base64');
      const value = buf.toString('utf8');
      buf.fill(0);
      return { ok: true, exists: true, value, available: true, reason: '' };
    }
    const { service, account } = splitPosixTarget(target);
    if (platform === 'darwin') {
      const secRes = runSpawn('/usr/bin/security', ['find-generic-password', '-s', service, '-a', account, '-w'], {
        timeout: 8000
      });
      if (isMacVaultUnavailable(secRes)) {
        return {
          ok: false,
          exists: false,
          value: '',
          available: false,
          reason: 'vault-unavailable',
          error: String(secRes.stderr || secRes.error?.message || '').trim() || 'macOS 钥匙串不可用或已锁定'
        };
      }
      if (secRes.status === 0 && secRes.stdout != null) {
        const value = Buffer.from(secRes.stdout).toString('utf8').replace(/\r?\n$/, '');
        return { ok: true, exists: true, value, available: true, reason: '' };
      }
      if (secRes.status === 44) {
        return { ok: true, exists: false, value: '', available: true, reason: '' };
      }
      const script = buildMacKeychainReadScript({ service, account });
      const jxaRes = runSpawn('/usr/bin/osascript', ['-l', 'JavaScript'], {
        input: script,
        stdio: ['pipe', 'pipe', 'pipe'],
        timeout: 8000
      });
      if (isMacVaultUnavailable(jxaRes)) {
        return {
          ok: false,
          exists: false,
          value: '',
          available: false,
          reason: 'vault-unavailable',
          error: String(jxaRes.stderr || jxaRes.error?.message || '').trim() || 'macOS 钥匙串不可用或已锁定'
        };
      }
      if (jxaRes.status === 0 && jxaRes.stdout) {
        const b64 = Buffer.from(jxaRes.stdout).toString('utf8').trim();
        if (b64) {
          try {
            const buf = Buffer.from(b64, 'base64');
            const value = buf.toString('utf8');
            buf.fill(0);
            return { ok: true, exists: true, value, available: true, reason: '' };
          } catch {}
        }
      }
      const jxaMsg = `${String(jxaRes.stderr || '')} ${String(jxaRes.stdout || '')}`;
      if (/-25300/.test(jxaMsg)) {
        return { ok: true, exists: false, value: '', available: true, reason: '' };
      }
      return {
        ok: false,
        exists: false,
        value: '',
        available: true,
        reason: 'read-failed',
        error: String(secRes.stderr || jxaRes.stderr || '').trim() || '读取钥匙串凭据失败'
      };
    }
    if (!hasLinuxDesktopKeyringEnv()) {
      return {
        ok: false,
        exists: false,
        value: '',
        available: false,
        reason: 'vault-unavailable',
        error: '未检测到桌面密钥环服务（Linux Secret Service 不可用）'
      };
    }
    const res = runSpawn('secret-tool', ['lookup', 'service', service, 'username', account], {
      timeout: 8000
    });
    if (res.error?.code === 'ENOENT') {
      return {
        ok: false,
        exists: false,
        value: '',
        available: false,
        reason: 'vault-unavailable',
        error: '未安装 secret-tool（libsecret-tools），当前 Linux 环境不支持系统密钥环'
      };
    }
    if (isLinuxVaultUnavailable(res)) {
      return {
        ok: false,
        exists: false,
        value: '',
        available: false,
        reason: 'vault-unavailable',
        error: String(res.stderr || res.error?.message || '').trim() || '系统密钥环不可用'
      };
    }
    if (res.status !== 0 || !res.stdout) {
      const errText = String(res.stderr || '').trim();
      if (res.status !== 0 && errText) {
        return { ok: false, exists: false, value: '', available: true, reason: 'read-failed', error: errText };
      }
      return { ok: true, exists: false, value: '', available: true, reason: '' };
    }
    const buf = Buffer.from(res.stdout);
    const value = buf.toString('utf8').replace(/\r?\n$/, '');
    buf.fill(0);
    return { ok: true, exists: Boolean(value), value, available: true, reason: '' };
  }

  function writeSecret(scopeKey, value, { userName = 'agy-powertools' } = {}) {
    if (!supported) {
      return { ok: false, available: false, reason: 'vault-unavailable', error: '当前系统不支持凭据库操作' };
    }
    const targetRes = resolveSecretTarget(scopeKey);
    if (!targetRes.ok) {
      return { ok: false, available: true, reason: 'invalid-scope', error: targetRes.error };
    }
    if (typeof value !== 'string' || !value) {
      return { ok: false, available: true, reason: 'invalid-value', error: '凭据内容不能为空' };
    }
    const target = targetRes.target;
    if (platform === 'win32' || wslMode) {
      const buf = Buffer.from(value, 'utf8');
      const b64 = buf.toString('base64');
      buf.fill(0);
      const { parsed, unavailable } = runWin32Raw('write', '', target, userName, b64);
      if (unavailable) {
        return { ok: false, available: false, reason: parsed?.reason || 'vault-unavailable', error: parsed?.error || '系统凭据管理器不可用' };
      }
      if (!parsed?.ok) {
        return { ok: false, available: true, reason: 'write-failed', error: parsed?.error || '写入系统凭据失败' };
      }
      return { ok: true, available: true, reason: '' };
    }
    const { service, account } = splitPosixTarget(target);
    if (platform === 'darwin') {
      const macWrite = writeMacSecret(service, account, value);
      if (!macWrite.ok) {
        return {
          ok: false,
          available: !macWrite.unavailable,
          reason: macWrite.unavailable ? 'vault-unavailable' : 'write-failed',
          error: macWrite.error || '写入钥匙串失败'
        };
      }
      return { ok: true, available: true, reason: '' };
    }
    if (!hasLinuxDesktopKeyringEnv()) {
      return {
        ok: false,
        available: false,
        reason: 'vault-unavailable',
        error: '未检测到桌面密钥环服务（Linux Secret Service 不可用）'
      };
    }
    const buf = Buffer.from(value, 'utf8');
    const res = runSpawn('secret-tool', ['store', '--label=Agy Powertools', 'service', service, 'username', account], {
      input: buf,
      stdio: ['pipe', 'ignore', 'pipe'],
      timeout: 8000
    });
    buf.fill(0);
    if (res.error?.code === 'ENOENT') {
      return {
        ok: false,
        available: false,
        reason: 'vault-unavailable',
        error: '未安装 secret-tool（libsecret-tools），当前 Linux 环境不支持系统密钥环'
      };
    }
    if (isLinuxVaultUnavailable(res)) {
      return {
        ok: false,
        available: false,
        reason: 'vault-unavailable',
        error: String(res.stderr || res.error?.message || '').trim() || '系统密钥环不可用'
      };
    }
    if (res.status !== 0) {
      return { ok: false, available: true, reason: 'write-failed', error: String(res.stderr || '').trim() || '写入系统密钥环失败' };
    }
    return { ok: true, available: true, reason: '' };
  }

  function deleteSecret(scopeKey) {
    if (!supported) {
      return { ok: false, available: false, reason: 'vault-unavailable', error: '当前系统不支持凭据库操作' };
    }
    const targetRes = resolveSecretTarget(scopeKey);
    if (!targetRes.ok) {
      return { ok: false, available: true, reason: 'invalid-scope', error: targetRes.error };
    }
    const target = targetRes.target;
    if (platform === 'win32' || wslMode) {
      const { parsed, unavailable } = runWin32Raw('remove', target);
      if (unavailable) {
        return { ok: false, available: false, reason: parsed?.reason || 'vault-unavailable', error: parsed?.error || '系统凭据管理器不可用' };
      }
      if (!parsed?.ok) {
        return { ok: false, available: true, reason: 'delete-failed', error: parsed?.error || '删除系统凭据失败' };
      }
      return { ok: true, available: true, reason: '' };
    }
    const { service, account } = splitPosixTarget(target);
    if (platform === 'darwin') {
      const res = runSpawn('/usr/bin/security', ['delete-generic-password', '-s', service, '-a', account], {
        stdio: ['ignore', 'ignore', 'pipe'],
        timeout: 8000
      });
      if (isMacVaultUnavailable(res)) {
        return {
          ok: false,
          available: false,
          reason: 'vault-unavailable',
          error: String(res.stderr || res.error?.message || '').trim() || 'macOS 钥匙串不可用或已锁定'
        };
      }
      if (res.status === 0 || res.status === 44) {
        return { ok: true, available: true, reason: '' };
      }
      return { ok: false, available: true, reason: 'delete-failed', error: String(res.stderr || '').trim() || '删除钥匙串凭据失败' };
    }
    if (!hasLinuxDesktopKeyringEnv()) {
      return {
        ok: false,
        available: false,
        reason: 'vault-unavailable',
        error: '未检测到桌面密钥环服务（Linux Secret Service 不可用）'
      };
    }
    const res = runSpawn('secret-tool', ['clear', 'service', service, 'username', account], {
      stdio: ['ignore', 'ignore', 'pipe'],
      timeout: 8000
    });
    if (res.error?.code === 'ENOENT') {
      return {
        ok: false,
        available: false,
        reason: 'vault-unavailable',
        error: '未安装 secret-tool（libsecret-tools），当前 Linux 环境不支持系统密钥环'
      };
    }
    if (isLinuxVaultUnavailable(res)) {
      return {
        ok: false,
        available: false,
        reason: 'vault-unavailable',
        error: String(res.stderr || res.error?.message || '').trim() || '系统密钥环不可用'
      };
    }
    if (res.status !== 0) {
      return { ok: false, available: true, reason: 'delete-failed', error: String(res.stderr || '').trim() || '删除系统密钥环凭据失败' };
    }
    return { ok: true, available: true, reason: '' };
  }

  function protectedSshEnvelopePath(target) {
    const name = createHash('sha256').update(target).digest('hex');
    return join(sshEnvelopeDir, `${name}.dpapi`);
  }

  function readWindowsEnvelope(target) {
    if (SSH_ENVELOPE_TARGET_RE.test(target)) {
      const path = protectedSshEnvelopePath(target);
      try {
        const entry = lstatSync(path);
        if (!entry.isFile() || entry.size < 1 || entry.size > MAX_PROTECTED_SSH_ENVELOPE_BYTES) {
          return { ok: false, error: '加密的 SSH 凭据备份文件无效' };
        }
        const encrypted = readFileSync(path).toString('base64');
        const decrypted = runWin32('unprotect-envelope', target, '', '', encrypted);
        return { ...decrypted, exists: true };
      } catch (error) {
        if (error?.code !== 'ENOENT') return { ok: false, error: '无法读取加密的 SSH 凭据备份' };
      }
    }
    return runWin32('read', target);
  }

  function writeTargetEnvelope(target, envelopeText, { userName = ACTIVE_USERNAME, expectedEmail = '', expectedHash = '' } = {}) {
    if (!supported) return { ok: false, error: '当前系统不支持凭据库操作' };
    if (typeof envelopeText !== 'string' || !envelopeText.trim()) return { ok: false, error: '凭据内容不能为空' };
    const normalizedExpected = normalizeEmail(expectedEmail);
    if (expectedEmail && !normalizedExpected) return { ok: false, error: '目标账号邮箱无效' };
    const normalizedExpectedHash = String(expectedHash || '').trim().toUpperCase();
    const buf = Buffer.from(envelopeText, 'utf8');
    const isSshEnvelope = SSH_ENVELOPE_TARGET_RE.test(target);
    try {
      const { email, refreshHash } = isSshEnvelope ? extractStandaloneOAuthEnvelopeMeta(buf) : extractCredentialMeta(buf);
      if (normalizedExpected && email !== normalizedExpected) {
        return mismatchResult(email, normalizedExpected);
      }
      const hash = shortHash(buf);
      if (normalizedExpectedHash && hash !== normalizedExpectedHash) {
        return { ok: false, error: 'credential changed since inspection' };
      }
      const bytes = buf.length;
      if (platform === 'win32' || wslMode) {
        const b64 = buf.toString('base64');
        if (isSshEnvelope) {
          const encrypted = runWin32('protect-envelope', target, '', '', b64);
          if (!encrypted.ok) return encrypted;
          if (!encrypted.data) return { ok: false, error: WIN32_DPAPI_ERROR };
          const ciphertext = Buffer.from(encrypted.data, 'base64');
          if (!ciphertext.length || ciphertext.length > MAX_PROTECTED_SSH_ENVELOPE_BYTES) {
            return { ok: false, error: '加密的 SSH 凭据备份文件无效' };
          }
          atomicWriteSecure(protectedSshEnvelopePath(target), ciphertext);
        } else {
          const written = runWin32('write', '', target, userName || ACTIVE_USERNAME, b64);
          if (!written.ok) return written;
        }
        return {
          ok: true,
          bytes,
          hash,
          ...(email ? { email } : {}),
          ...(refreshHash ? { refreshHash } : {})
        };
      }
      const { service, account } = splitPosixTarget(target);
      if (platform === 'darwin') {
        const macWrite = writeMacSecret(service, account, envelopeText);
        if (!macWrite.ok) return { ok: false, error: macWrite.error || '写入钥匙串失败' };
        return {
          ok: true,
          bytes,
          hash,
          ...(email ? { email } : {}),
          ...(refreshHash ? { refreshHash } : {})
        };
      }
      const writeRes = runSpawn('secret-tool', ['store', '--label=Agy Powertools', 'service', service, 'username', account], {
        input: buf,
        stdio: ['pipe', 'ignore', 'pipe'],
        timeout: 8000
      });
      if (writeRes.error?.code === 'ENOENT') {
        return { ok: false, error: '未安装 secret-tool（libsecret-tools），当前 Linux 环境不支持系统密钥环' };
      }
      if (writeRes.status !== 0) {
        return { ok: false, error: String(writeRes.stderr || '').trim() || '写入密钥环失败' };
      }
      return {
        ok: true,
        bytes,
        hash,
        ...(email ? { email } : {}),
        ...(refreshHash ? { refreshHash } : {})
      };
    } catch (error) {
      return { ok: false, error: error?.message || '写入 SSH 凭据备份失败' };
    } finally {
      buf.fill(0);
    }
  }

  function readTargetEnvelope(target, { expectedEmail = '', expectedHash = '' } = {}) {
    if (!supported) return { ok: false, exists: false, error: '当前系统不支持凭据库操作' };
    const normalizedExpected = normalizeEmail(expectedEmail);
    if (expectedEmail && !normalizedExpected) return { ok: false, exists: false, error: '目标账号邮箱无效' };
    const normalizedExpectedHash = String(expectedHash || '').trim().toUpperCase();
    let buf = null;
    try {
      if (platform === 'win32' || wslMode) {
        const readRes = readWindowsEnvelope(target);
        if (!readRes.ok) return { ...readRes, exists: false };
        if (!readRes.exists || !readRes.data) return { ok: true, exists: false, envelope: '', hash: '' };
        buf = Buffer.from(readRes.data, 'base64');
      } else {
        const { service, account } = splitPosixTarget(target);
        if (platform === 'darwin') {
          const secret = readMacSecret(service, account, { preferJxa: service === VAULT_SERVICE || service === SSH_VAULT_SERVICE });
          if (secret === null) return { ok: true, exists: false, envelope: '', hash: '' };
          buf = Buffer.from(secret, 'utf8');
        } else {
          const res = runSpawn('secret-tool', ['lookup', 'service', service, 'username', account], {
            timeout: 8000
          });
          if (res.error?.code === 'ENOENT') {
            return { ok: false, exists: false, error: '未安装 secret-tool（libsecret-tools），当前 Linux 环境不支持系统密钥环' };
          }
          if (res.status !== 0 || !res.stdout) return { ok: true, exists: false, envelope: '', hash: '' };
          buf = Buffer.from(res.stdout);
        }
      }
      const { email, refreshHash } = SSH_ENVELOPE_TARGET_RE.test(target)
        ? extractStandaloneOAuthEnvelopeMeta(buf)
        : extractCredentialMeta(buf);
      if (normalizedExpected && email !== normalizedExpected) {
        return { ...mismatchResult(email, normalizedExpected), exists: true };
      }
      const hash = shortHash(buf);
      if (normalizedExpectedHash && hash !== normalizedExpectedHash) {
        return { ok: false, exists: true, error: 'credential changed since inspection' };
      }
      return {
        ok: true,
        exists: true,
        envelope: buf.toString('utf8'),
        bytes: buf.length,
        hash,
        ...(email ? { email } : {}),
        ...(refreshHash ? { refreshHash } : {})
      };
    } catch (error) {
      return { ok: false, exists: Boolean(buf), error: error?.message || '读取 SSH 凭据备份失败' };
    } finally {
      buf?.fill(0);
    }
  }

  return {
    supported,
    get backend() { return resolveBackend(); },
    wslMode,
    probe,
    has,
    inspect,
    copy,
    remove,
    readSecret,
    writeSecret,
    deleteSecret,
    writeTargetEnvelope,
    readTargetEnvelope,
    secretTargetFor: scopeKey => secretTargetFor(scopeKey, { wslDistro: distro }),
    sshTargetFor: (host, accountId) => sshVaultTargetFor(host, accountId, { wslDistro: distro }),
    targetFor,
    saveActiveTo: (accountId, opts) => copy(ACTIVE_TARGET, targetFor(accountId), opts),
    restoreToActive: (accountId, opts) => copy(targetFor(accountId), ACTIVE_TARGET, { ...opts, userName: ACTIVE_USERNAME }),
    hasSaved: accountId => has(targetFor(accountId)),
    inspectSaved: accountId => inspect(targetFor(accountId)),
    inspectActive: () => inspect(ACTIVE_TARGET),
    removeSaved: accountId => remove(targetFor(accountId))
  };
}

export function readSecret(scopeKey, opts = {}) {
  const vault = opts?.vault || createCredentialVault(opts);
  return vault.readSecret(scopeKey);
}

export function writeSecret(scopeKey, value, opts = {}) {
  const vault = opts?.vault || createCredentialVault(opts);
  return vault.writeSecret(scopeKey, value, opts);
}

export function deleteSecret(scopeKey, opts = {}) {
  const vault = opts?.vault || createCredentialVault(opts);
  return vault.deleteSecret(scopeKey);
}
