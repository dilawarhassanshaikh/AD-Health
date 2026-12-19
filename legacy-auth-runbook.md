# Legacy authentication and GPO scope runbook

1. Start with the default read-only report to review replication, DNS, stale computer candidates, and direct GPO scope.
2. Agree on a representative audit window and target list. Include domain controllers **and the systems accepting authentication** (for example file servers, IIS hosts, and clients where applicable). A DC-only snapshot does not cover every destination. Use your organization's approved log-read access, or review already-forwarded telemetry separately when remote event logs are unavailable.
3. Run the collector with `-IncludeLegacyAuth`. Review source host, event ID, record ID, time, identity if available, and the collection gaps. A row is a signal, not an ownership or dependency confirmation.
4. Assign each dependency to an owner. Confirm whether it is intentional, test a modern alternative, and stage any enforcement change separately with a rollback plan.

| Signal | Evidence used | Interpretation |
|---|---|---|
| NTLMv1 candidate | Security 4624, NTLM package + NTLM V1 label | Not a confirmed negotiation. Windows can emit the label without NTLMv2 key material. Anonymous/unattributed entries must not be counted as named-object use. 4776 does not identify the NTLM version. |
| Windows Digest | Security 4624, explicit WDigest or Digest package | A logon-package observation, not a WDigest credential-caching check. Separately review the effective `UseLogonCredential` setting in endpoint configuration evidence. HTTP Digest or SASL DIGEST-MD5 may require service-specific logs. |
| Kerberos RC4/DES | Successful DC Security 4768/4769, weak ticket or (where present) session-key encryption | The requester and service are distinct. Do not assume the record proves the account's complete supported encryption configuration. |
| Unsigned / cleartext LDAP | DC Directory Service 2889, per-client bind detail; 2887, permitted daily summary | A 2889 attempt alone does not prove it was allowed. 2887 does not attribute an object. Per-client logging depends on diagnostics. |
| LDAP channel binding | DC Directory Service 3039 | TLS channel-binding validation failure; not evidence of cleartext LDAP. |
| SMBv1 | SMBServer Audit 3000 | Connection attempt handled by the server. Not proof of success or a named account. Enable or verify auditing separately under change control. |

These are the signals implemented, not an inventory of every legacy protocol. Check TLS 1.0/1.1, standalone HTTP Digest, SASL DIGEST-MD5, and application-specific protocols with server, proxy, or network telemetry approved for that system. This report does not probe servers, alter logging, or enforce settings. A quiet log, missing source, unverified audit policy, or truncated result is not a compliance pass.

## Domain account policies

Review the Default Domain Policy link at the domain root. Domain-wide Password, Account Lockout, and Kerberos policy must be assessed at the domain root, including competing enabled root links. An OU-only account policy can legitimately affect local computer accounts; it does not set the defaults for domain accounts. Do not move ordinary workstation/server baselines or domain-controller-specific settings to the root just to satisfy this check. Fine-grained password policies can legitimately target users or global security groups and require separate validation. Direct GPO configuration is not resultant policy; check the effective default and any user exceptions manually before changing anything.

### Microsoft references

- [NTLMv1 on domain controllers](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/audit-domain-controller-ntlmv1) and [why the NTLMv1 label can be misleading](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/authentication-package-listed-as-ntlmv1-security-audit-event)
- [Microsoft Digest authentication](https://learn.microsoft.com/en-us/windows/win32/secauthn/microsoft-digest-authentication) and [Windows guest configuration baseline](https://learn.microsoft.com/en-us/azure/governance/policy/samples/guest-configuration-baseline-windows)
- [Kerberos RC4 auditing](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [LDAP signing](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing) and [LDAP channel binding](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding)
- [SMBv1 auditing](https://learn.microsoft.com/en-us/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3)
- [Group Policy application rules for domain controllers](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/group-policy-application-rules-for-domain-controller)
