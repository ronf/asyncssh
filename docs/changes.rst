.. currentmodule:: asyncssh

Change Log
==========

Security advisories, including which releases fix them, are listed on
`GitHub <https://github.com/ronf/asyncssh/security/advisories>`_.

Release 2.26.0 (30 Dec 2026)
----------------------------

Upgrade notes:

* Hybrid ML-DSA host keys and certificates are now preferred over
  classical ones. If hybrid host certificates are signed by a new CA,
  add it to known_hosts on clients before using them on servers.

* Digit-only strings such as "3600" are no longer accepted as relative
  times in certificate validity times and SSHSIG allowed signers, to
  avoid confusion with absolute times such as YYYYMMDDHHMMSS. Add a
  sign or units, such as "+3600" or "1h". Epoch times must be passed
  as numbers rather than strings.

* User certificates with a force-command option are now rejected when
  the matching cert-authority entry in authorized_keys has a different
  command option. Previously, the command in the certificate was used.

* Keys with the restrict option in authorized_keys can no longer open
  TUN/TAP tunnels, even if the application allows them.

* Host names, ports, and user names containing unsafe characters are
  now rejected when used in ProxyCommand, RemoteCommand, or "Match
  exec". Names such as DOMAIN\\user still work if set literally by
  Hostname or User in a config file, or if they match the local
  username reported by the OS.

* In client configs, a literal '%' in "Match exec" commands and in
  UserKnownHostsFile must now be written as '%%'.

* When a client config uses canonicalization or "Match final",
  settings from the first pass now take precedence over those in
  "Match final" and "Match canonical" blocks, and Hostname is now
  canonicalized rather than the name passed to connect(). This matches
  OpenSSH.

* RefuseConnection and RequiredRSASize in config files were previously
  ignored, but are now enforced. Check any config which sets them.

* Clients with "IdentityFile none" in their config no longer load
  default keys, and those with IdentitiesOnly set no longer offer
  other SSH agent keys when no matching identities can be loaded.

* SFTP and SCP downloads no longer follow existing local symlinks with
  the same name as a requested file or directory. To write to a file
  through a link, provide the full path of the link as the
  destination.

* Opening a named pipe over SFTP or SCP now returns an error, as do
  glob matches and SFTP rmtree() calls which exceed a depth of 128.
  For glob matches, this counts both the directories searched and the
  components in the pattern.

* Wildcards in SFTP glob patterns now match characters rather than
  bytes, so patterns for non-ASCII file names may need to be updated.

* readline() and readuntil() now wait when unread data on another
  stream fills the receive window. Applications which don't read
  stderr should redirect it.

* If the SSH connection closes early, run() and wait() with check set
  now raise an error when no exit status was received, rather than
  treating this as success. Requests to set up local port, path, or
  SOCKS forwarding raise ConnectionLost if the listener isn't ready
  yet.

* Some type annotations were updated to be more accurate. Type checkers
  may report new errors in code which passes the wrong type of data
  (str vs. bytes) to channels and processes.

Changes:

* Added support for hybrid post-quantum ML-DSA-44/Ed25519 and
  ML-DSA-87/ECDSA P-384 keys and OpenSSH certificates, including in
  SSH agents. To match OpenSSH, these are enabled and preferred by
  default, and keys with OpenSSH's default file names are loaded
  automatically.

* Added support for ECDSA P-384 keys and certificates on FIDO2
  security keys, including WebAuthn signatures, matching OpenSSH 10.7.

* Added support for Ed25519 and Ed448 keys on PKCS#11 tokens, and for
  keys which need a PIN for every signature, such as those in the
  digital signature slot of a YubiKey. Ed448 requires a version of
  python-pkcs11 newer than 0.7.0.

* Added more examples to the documentation, including connecting
  through a jump host, running commands in parallel, streaming output,
  setting timeouts, and interacting with a remote shell.

* Added publishing of releases to PyPI from GitHub Actions using
  Trusted Publishing, with attestations. Thanks go to Sviatoslav
  Sydorenko for suggesting this.

* Added support for "touch-required" and "verify-required" options in
  allowed signers, matching OpenSSH 10.7.

* Added support for percent tokens such as %h and %r in "Match exec"
  in client configs, with the same checks as in ProxyCommand. Thanks
  go to GitHub user majinbuu-code for reporting this issue and GitHub
  user ducnt3 for contributing the fix.

* Added support for percent tokens and environment variables in
  UserKnownHostsFile, and for the %j (jump hosts) and %k (host key
  alias) tokens. Thanks go to GitHub user eeshsaxena for contributing
  the UserKnownHostsFile and %k support.

* Added support for the RefuseConnection and RequiredRSASize options
  in client and server config files.

* Added support for "IdentityAgent SSH_AUTH_SOCK" in client config
  files, to use the agent set in the environment. Thanks go to Mark
  Colley for contributing this feature.

* Added support for time units in the ConnectTimeout,
  ServerAliveInterval, ClientAliveInterval, and LoginGraceTime config
  options, allowing values such as "30s" or "1h30m". Thanks go to
  Felipe Rocha for contributing this improvement.

* Added support for tracking forwarded connections by passing a
  tracker_factory when setting up local or remote port and path
  forwarding. Thanks go to GitHub user AlexMKX for contributing this
  feature.

* Added support for the standard names for SSH agent forwarding
  defined in RFC 9987. The OpenSSH-specific names are still used with
  peers which don't support the standard ones.

* Changed the default algorithm order to prefer post-quantum key
  exchange over GSS, and to prefer Curve448, Ed448, P-384, and P-521
  over Curve25519, Ed25519, and P-256. Clients still try GSS first
  when they have no trusted host key or CA for a server.

* Changed compression to no longer match repeated strings, matching
  OpenSSH 10.6. This prevents someone able to send data on one channel
  from guessing data sent on another, but makes compression less
  effective. Compression is off by default, and only used when a
  client requests it.

* Changed X.509 certificate chains received from a peer to be rejected
  if they contain certificates which aren't in DER format, as required
  by RFC 6187.

* Changed SSHAgentClient.add_keys() to have the agent delete
  certificates five minutes after they expire, matching OpenSSH. This
  can be disabled by setting the new expire_certs argument to False.

* Limited the GSS client to Kerberos on UNIX systems, avoiding a delay
  when connecting from macOS with many identities in the keychain.

* Changed client configs to keep settings from the first pass when
  parsed a second time, and to always do this when canonicalizing host
  names, matching OpenSSH. Options objects created for the same host
  now support this as well. Thanks go to Mansur Akhmadi for reporting
  the lost settings and contributing that fix.

* Changed handling of UserKnownHostsFile and GlobalKnownHostsFile in
  config files to skip files which don't exist, matching OpenSSH.

* Improved handling of multiple jump hosts to ignore whitespace around
  commas and to report an invalid port before connecting to any hosts.
  A connect timeout set for a later host now includes the time to
  connect to the hosts before it.

* Added a limit of 32 nested ProxyJump connections, matching OpenSSH,
  so a loop in the config is reported as an error. Also fixed a
  connection being left open when a ProxyJump host was itself reached
  through another one.

* Added a depth limit of 128 to SFTP and SCP glob matching and to SFTP
  rmtree(), matching the limit on recursive copies. Thanks go to
  GitHub user threalwinky for reporting this issue.

* Added a limit of 128 MiB on unsent data queued on a connection, or 1
  MiB before authentication completes, closing connections which exceed
  it. Sending this data also no longer blocks other connections.

* Improved type annotations to catch use of the wrong type of data
  (str vs. bytes) on channels and processes, and to accept all
  supported values for private keys, certificates, passphrases, and
  SFTP block size.

* Fixed an issue where a client could use an unlimited amount of
  memory by sending data while an async callback was running during
  authentication.

* Fixed issues where handling many small packets, short lines, or
  small writes, or sending a lot of queued data, could block the event
  loop. Thanks go to GitHub user bl4ckw4t3r-sec for reporting most of
  these issues and suggesting fixes.

* Fixed use of a callable or coroutine as a passphrase with PKCS#1 and
  PKCS#8 keys when no public key or certificate is available, with
  keys passed in as bytes, and fixed use of a coroutine with default
  client keys.

* Fixed an issue where trailing whitespace in the comment of an
  OpenSSH public key or certificate was lost on import. Thanks go to
  Lenin Mookiah for reporting this issue and contributing the fix.

* Fixed loading of resident keys from newer security keys which have
  stronger permission checks, and changed load_resident_keys() to skip
  keys with unsupported algorithms rather than failing.

* Fixed loading keys from PKCS#11 tokens which store public keys only
  in separate objects, such as SoftHSM, and the key_id argument in
  load_pkcs11_keys(), which never matched any keys.

* Fixed absolute time strings to reject digit-only values which aren't
  8, 12, or 14 digits long, rather than misreading them. Relative
  times passed as strings must now include a sign or units. Thanks go
  to Saifullah Fayyaz for reporting this and contributing the fix.

* Fixed handling of user certificates with a force-command option to
  only accept them when any command option in the matching
  authorized_keys entry is identical, as in OpenSSH. Thanks go to
  Zhipeng (@IceByte0X) of Xunru Security for reporting this issue.

* Fixed the restrict option in authorized_keys to also reject TUN/TAP
  tunnel requests, as in OpenSSH. Thanks go to F1Security Team HLML
  (@HLMLSAMDO) for reporting this issue.

* Fixed host keys and certificates marked as revoked for a host in
  known_hosts to be rejected on all ports. Previously, they could
  still be trusted on a non-default port with its own trusted entry.

* Added checks for unsafe host names, ports, and user names
  substituted into ProxyCommand, and tightened those done for
  RemoteCommand. As in OpenSSH, names set literally in a config file
  and the local username reported by the OS are not checked. Thanks go
  to Alex J. for reporting this issue.

* Fixed clients to not load default keys when a config file sets
  IdentityFile to "none", and to not offer all of the keys in an SSH
  agent when IdentitiesOnly is set but no identities could be loaded.
  Thanks go to Mark Colley for contributing the IdentityFile fix.

* Fixed client connections failing when a config file sets User to
  "none". As in OpenSSH, this is now treated as an ordinary user name.
  Thanks go to Alex J. for reporting this issue.

* Fixed agent_path=None and "IdentityAgent none" to disable use of an
  agent on Windows. Previously, keys in Pageant or the default OpenSSH
  agent could still be used.

* Fixed an issue where a failed rename of a directory containing
  symlinks on an SFTP server with a chroot could leave links pointing
  outside of it. Thanks go to GitHub user offyotto for reporting this
  and suggesting a fix, and to ConnorDev (@ConnorDev1337) for
  independently reporting it.

* Fixed an issue on Linux and macOS where symlinks which resolve to
  very long paths could be used to escape an SFTP server's chroot or
  write outside of the directory in a recursive SFTP download. Thanks
  go to GitHub user kian0417 for reporting this issue.

* Fixed an issue on Windows where links created or renamed by an SFTP
  client using a path with mixed separators could point outside of the
  chroot directory. Thanks go to Alex J. for reporting this issue.

* Fixed SFTP downloads to prevent a malicious server from using
  symlinks to write to files which weren't requested, and SCP
  downloads from following local symlinks out of the target directory.
  Thanks go to Alex J. and Dickson Wu for reporting these issues, and
  to Dickson for suggesting a fix.

* Fixed an issue where resolving very long paths or paths with a large
  number of symlinks in the SFTP client and server could block the
  event loop. Limits are now set on both. Thanks go to F1Security Team
  HLML (@HLMLSAMDO) for reporting this issue.

* Fixed an issue where opening a named pipe over SFTP or SCP could
  block the event loop. An error is now returned instead. Thanks go to
  Dickson Wu for reporting this issue and suggesting a fix.

* Fixed SFTP reads and copies returning no data for files which don't
  report their size, such as those in /proc. Thanks go to GitHub user
  mislam09 for reporting this issue and contributing the fix.

* Fixed an issue where SFTP and SCP reads of special files such as
  /proc/kmsg could block the event loop when no more data was
  available. These reads now end as if they reached the end of the
  file.

* Fixed SFTP remote copies ending early without an error if a read on
  the server returned less data than requested, and read_parallel() on
  SFTP files opened with block_size set to None.

* Fixed sparse SFTP copies of files which end in a hole, which were
  previously truncated. On Windows, extending a sparse file now leaves
  a hole when pywin32 is installed. Thanks go to Mark Colley for
  reporting the truncation and contributing a fix.

* Fixed wildcards in SFTP glob patterns to match characters rather
  than bytes in non-ASCII file names, using the configured path
  encoding. Thanks go to Zpoken Dev for contributing this fix.

* Fixed channels being left open when opening them was cancelled or
  failed after the server confirmed it, and a race which could raise
  an internal error if the SSH connection closed during an open.
  Thanks go to GitHub user lillecarl for reporting these issues and
  contributing the fixes.

* Fixed run() and wait() to raise an error when check is set and the
  SSH connection closes before an exit status is received.

* Fixed an issue where redirected process output could close the
  entire SSH connection if it arrived after the process exited, or on
  stderr after stdout had ended. EOF is now sent only after both have
  ended.

* Fixed readline() and readuntil() returning early when unread data on
  another stream fills the receive window, and a decoding error when
  stderr data arrived in the middle of a multi-byte character on
  stdout, or vice versa. Thanks go to Mark Colley for reporting these
  issues.

* Fixed keepalive handling so that partial packets no longer delay the
  detection of an unresponsive peer, and any complete packet from the
  peer now counts as a response.

* Fixed a BufferError when receiving data on PyPy 8.0 or later,
  introduced in AsyncSSH 2.25.0. Thanks go to René Krell for reporting
  this issue.

* Fixed issues where forwarding listeners could be left open after a
  failed X11 request, when a UNIX domain socket path was forwarded
  more than once, or if the SSH connection closed during setup. Thanks
  go to GitHub user bl4ckw4t3r-sec for reporting these and suggesting
  a fix.

* Fixed forwarded connections to be closed when the SSH connection
  closes before the connection to the destination is fully open.
  Thanks go to GitHub user AlexMKX for reporting this issue.

* Fixed issues where the line editor could block the event loop when
  repeatedly redrawing a long line, or queue unlimited output when a
  client didn't read it. Thanks go to GitHub user bl4ckw4t3r-sec for
  reporting these issues and suggesting a fix.

* Fixed the line editor to not send ANSI cursor sequences to terminals
  which don't support them, and an error when editing input after line
  mode is disabled and re-enabled. Thanks go to Mark Colley for
  reporting these issues and contributing fixes.

* Fixed delivery of input received along with a line when a session
  disables line mode, and line editor display errors with long prompts
  and wide characters.

Release 2.25.0 (18 Dec 2026)
----------------------------

Upgrade notes:

* SHA-1 RSA signatures are now disabled by default. To connect to
  peers which only support SHA-1, ssh-rsa must be explicitly enabled
  and listed first, such as with "^ssh-rsa".

* Servers now limit unauthenticated connections, failed authentication
  attempts, and open sessions by default. Busy servers may need to
  raise max_startups, max_auth_tries, or max_sessions.

* OpenSSH certificates with no principals, or signed with ssh-rsa
  (SHA-1) or ssh-dss, are now rejected by default.

* Parsing of authorized_keys and allowed_signers is stricter, and an
  invalid entry can prevent the entire file from loading. Check these
  files before upgrading, including for doubled backslashes in
  options.

* In config files, matching Match blocks in server config now override
  global options, relative Include paths in server config are relative
  to the system SSH config directory, and Match criteria can no longer
  be written as name=value.

* Callers of validate_sshsig() which use a namespace other than 'file'
  must now pass it in the namespace argument.

* Certificates in X.509 trusted certificate hash directories must now
  be in PEM format.

* Private key files written by earlier releases may be readable by
  other users, so their permissions should be checked.

Changes:

* Added max_startups, per_source_max_startups, and
  per_source_net_block_size options to limit unauthenticated
  connections on servers, along with the matching OpenSSH config
  options. The default max_startups of 10:30:100 may need to be raised
  on servers with a high rate of incoming connections.

* Added max_auth_tries and max_sessions options, and support for
  MaxAuthTries and MaxSessions in server config, to limit failed
  authentication attempts and open sessions on a connection. These
  default to 6 and 10, matching OpenSSH, and can be set to None to
  remove the limit.

* Disabled SHA-1 RSA signatures by default for user authentication and
  host keys, matching OpenSSH 8.8. RSA keys still work with SHA-2
  signatures, but ssh-rsa must now be explicitly enabled to connect to
  peers which only support SHA-1.

* Added pubkey_signature_algs and hostbased_signature_algs options,
  and support for PubkeyAcceptedAlgorithms and
  HostbasedAcceptedAlgorithms in config. These can include certificate
  algorithms, and are now enforced by servers. If not set, the
  existing signature_algs option is used for both.

* Changed clients to try signature algorithms in the order listed, and
  to no longer assume SHA-1 when a server doesn't report which ones it
  supports. Connecting to servers limited to SHA-1 now requires
  listing ssh-rsa first, such as with "^ssh-rsa".

* Added support for server_host_key_algs and HostKeyAlgorithms on
  servers, to limit the host key algorithms they offer.

* Added a ca_signature_algs option and support for
  CASignatureAlgorithms, to limit how OpenSSH certificates can be
  signed. Certificates signed with ssh-rsa (SHA-1) or ssh-dss are now
  rejected by default.

* Changed OpenSSH certificates with no principals to be rejected,
  matching OpenSSH 10.3. Previously, these were valid for any host or
  user. Principals in host certificates can now contain wildcards.

* Added support for host-bound public key authentication and SSH agent
  session binding, allowing use of agent keys with destination
  constraints (ssh-add -h). Thanks go to Ondřej Suk for requesting
  this.

* Added support for the restrict, expiry-time, and permitlisten
  options in authorized_keys, and made option names there and in
  allowed_signers case-insensitive. Previously, these options were
  silently ignored.

* Added support for verify-required in authorized_keys and user
  certificates, to require user verification on security keys. SSHSIG
  validation also enforces this, and now rejects certificates with any
  other critical options.

* Changed options in matching Match blocks in server config to
  override global options, matching OpenSSH. Previously, the first
  value in the file was used, even if it was a global option.

* Changed config parsing to match OpenSSH in how it handles equals
  signs and relative paths. Match criteria can no longer be written as
  name=value, and relative Include paths in server config are now
  relative to the system SSH config directory rather than ~/.ssh.

* Changed authorized_keys parsing to not allow misplaced quotes,
  missing option values, or values on options which don't take one.
  Unlike OpenSSH, these errors prevent the entire file from loading.
  When conflicting touch-required or verify-required options are
  given, the last one is now used.

* Changed allowed_signers parsing to also reject files with unknown or
  repeated options. Thanks go to GitHub user zpoken-dev for
  contributing this change.

* Changed authorized_keys and allowed_signers options to keep any
  backslash which doesn't escape a quote, matching OpenSSH. Doubled
  backslashes in existing files should be changed to single ones.
  Thanks go to GitHub user zpoken-dev for contributing this fix.

* Changed host patterns which contain a '/' but aren't valid CIDR
  networks to be reported as errors in authorized_keys, known_hosts,
  and config files. Previously, these never matched, so hosts in a
  negated pattern weren't excluded.

* Added a namespace argument to validate_sshsig(), which must match
  the namespace in the signature. It defaults to 'file', so callers
  using other namespaces must now set it, or pass None to allow any.

* Changed host name matching in config, known_hosts, authorized_keys,
  and host certificates to be case-insensitive, matching OpenSSH, so
  negated and revoked patterns with uppercase letters now apply.
  Thanks go to GitHub user marco8154 for reporting this issue and
  providing proof of concept code.

* Changed host names to be converted to lowercase before they're
  passed to validation callbacks or used in the %h and %C config
  tokens, and to ignore trailing dots during hostname
  canonicalization.

* Changed wildcard matching of users, principals, namespaces, and SFTP
  file names on Windows to be case-sensitive, matching OpenSSH, except
  for users in server config.

* Changed newly created private key files to only be accessible by
  their owner. Permissions on existing files aren't changed, so files
  written by earlier releases should be checked. Thanks go to Dickson
  Wu for reporting this issue and providing proof of concept code.

* Changed connections to be closed if a peer requests another key
  exchange before authentication is complete. Thanks go to GitHub user
  BoBppy for reporting this issue and providing proof of concept code.

* Changed connections to be closed if a peer sends unrelated messages
  during key exchange, or a client attempts authentication before
  requesting that service. Thanks go to Sebastian Bensing for
  reporting the key exchange issue.

* Changed automatic key re-exchange to count data received as well as
  data sent, and to limit the number of packets and amount of data
  sent with one key. Thanks go to Sebastian Bensing for suggesting
  that received data be counted.

* Changed Diffie-Hellman group exchange to require at least 2048 bits,
  matching OpenSSH, and to enforce the size range requested by a
  client. Thanks go to GitHub user jiliheng0123 for reporting the size
  range issue and suggesting a fix.

* Changed the default order of key exchange algorithms to prefer
  mlkem1024nistp384-sha384 over mlkem768nistp256-sha256.

* Changed async auth_completed() callbacks in SSHServer to finish
  before client requests to open sessions or set up forwarding are
  handled. Thanks go to Joshua Broekhuijsen for reporting this issue.

* Changed X.509 trusted certificate hash directories to be searched by
  OpenSSL. Certificates in them must now be in PEM format.

* Added a limit of 128 directory levels in recursive SFTP and SCP
  copies.

* Added limits on key derivation when decrypting private keys, to
  avoid hangs on import. PKCS#8 keys are limited to 10,000,000
  iterations, and OpenSSH keys to 1,048,576 bcrypt rounds.

* Changed connections to be closed if a peer has more than 256
  unprocessed requests or unread session events, and fixed errors seen
  when many requests were queued.

* Improved performance when receiving many small packets at once, or
  large packets in small pieces. Thanks go to Fabian Bäumer for
  suggesting this change.

* Improved type hints on functions such as connect() and listen() to
  show their actual arguments. Thanks go to Junyi Lou for contributing
  this change and GitHub user hnwg for suggesting related fixes.

* Improved type hints on SFTPName to show whether names are str or
  bytes. Thanks go to GitHub users alex-eri and vivodi for reporting
  this issue and suggesting this approach.

* Suppressed deprecation warnings about DSA in version 51 and later of
  the cryptography package. Thanks go to Marat Sharafutdinov for
  reporting this issue.

* Fixed GSS key exchange and the %C config token to work when Python
  is running in FIPS mode. Thanks go to Filipe Rosset for contributing
  this fix.

* Fixed an SFTP chroot escape issue involving hard links to symlinks.
  Thanks go to GitHub user hgrgr for reporting this issue and
  providing proof of concept code.

* Fixed SFTP servers to limit the size and number of queued read
  replies, and to not let copy-data requests block other sessions.
  Thanks go to Dickson Wu for reporting these issues, providing
  detailed analysis, and suggesting fixes.

* Fixed a remaining timing difference in handling corrupt packets when
  using CBC ciphers with a non-ETM MAC. Thanks go to Fabian Bäumer for
  reporting this issue.

* Fixed client config values to only be expanded once when multiple
  config files are loaded. Thanks go to zx (Jace) for reporting this
  issue and providing proof of concept code.

* Fixed clients to reject a server host key or signature which doesn't
  match the negotiated host key algorithm.

* Fixed the default preference order of host key algorithms. Since
  2.14.0, clients have preferred RSA over Ed25519 and ECDSA.

* Fixed servers to prove possession of RSA host keys using SHA-2, and
  to send host keys when requested on connections made with
  connect_reverse() and run_server(). Also fixed clients to ignore
  invalid host key messages rather than closing the connection.

* Fixed connections to be closed if a peer reuses a channel number
  which is still in use. Thanks go to Zhiyuan Wu for reporting this
  issue.

* Fixed a race condition where a connection error could be lost when a
  channel was closed. Thanks go to GitHub user DadaLui1984 for
  reporting this issue and testing the fix.

* Fixed clients to ignore extra data at the end of an authentication
  banner, allowing connections to some Huawei network devices. Thanks
  go to GitHub user zpoken-dev for contributing this fix.

* Fixed querying supported extensions on newer OpenSSH agents, and the
  signature algorithm used for RSA agent keys with certificates.

* Fixed certificate import to raise KeyImportError on unsupported or
  malformed X.509 certificates, and to check that a certificate's
  algorithm name matches its contents.

* Fixed generation of X.509 certificates to default to the CA key's
  hash algorithm, avoiding failures when key types differ.

* Fixed export of public keys and certificates to replace line breaks
  in comments with spaces, so a comment can't add lines to the output.

* Fixed SFTP handling of out-of-range times, malformed extensions,
  reads past the end of a file, and relative symlinks with a chroot,
  and fixed remote_copy() to close the files it opens.

* Fixed SCP handling of invalid times, local paths containing colons,
  and copies between remote hosts which fail to start.

* Fixed X11 and agent forwarding to not leave listeners open after a
  connection closes, and to close a session when its request for X11
  forwarding fails.

* Fixed tunnel connections to be closed when a connection made through
  them fails, is cancelled, or times out.

* Fixed errors on redirected process input and output to no longer
  close the connection or cause wait() to hang.

* Fixed servers to not close the connection when a client cancels a
  forward which isn't active, and dynamic port forwarding to ignore
  data sent after a SOCKS request is rejected.

* Fixed a number of documentation errors. Thanks go to Daniel Hollas
  for contributing one of these fixes.

Release 2.24.2 (27 Nov 2026)
----------------------------

* Added support for Python 3.15.

* Added support for the AcceptEnv server config option and a new
  accept_env argument in SSHServerConnectionOptions, allowing a server
  to filter which environment variables a client is allowed to set.
  Patterns can include '*' and '?' wildcards. For backward
  compatibility, the default remains to accept all variables.

* Added support for the SetEnv server config option and a new env
  argument in SSHServerConnectionOptions, allowing a server to set
  environment variables in all sessions. These take precedence over
  both client-provided environment variables and environment options
  in authorized_keys. SetEnv parsing on both the client and server
  now matches OpenSSH.

* Added support for '-' prefixed patterns in SendEnv, matching OpenSSH,
  to remove previously listed patterns, with "-\*" clearing the list.
  As an AsyncSSH extension, this is also supported in AcceptEnv.

* Changed environment options in authorized_keys to take precedence
  over environment variables sent by the client, matching OpenSSH.
  Requests from clients to set environment variables after a session
  is started are now ignored. Thanks go to Hemanth Kumar M J for
  reporting this issue and suggesting a fix.

* Changed config file parsing to split lines into arguments the same
  way OpenSSH does. Comments are now allowed at the end of a line,
  and a backslash is kept unless it escapes a quote, backslash, or
  space, so Windows paths no longer need to be quoted.

* Changed config file Include patterns to skip hidden files and
  directories unless they are explicitly named, and to load matching
  files in sorted order, matching OpenSSH. Thanks go to Piotr Czapla
  for reporting this and suggesting a fix.

* Added support for the nettle 4 UMAC API, and improved loading of
  the nettle library on Windows to pick a version matching the
  architecture of the running Python. Thanks go to Georg Sauthoff for
  reporting the nettle 4 incompatibility and suggesting a fix.

* Improved the performance of the ChaCha20-Poly1305 cipher by about
  1.2-1.5x for small packets. Thanks go to Israel Fruchter for
  pointing out the performance concern and providing initial
  benchmarks.

* Improved the performance of SFTP attribute and other record
  handling. Thanks go to Dex Hünter for pointing out this issue.

* Improved the performance of logging by skipping argument conversion
  for log messages which aren't enabled. Thanks go to Israel Fruchter
  for reporting this issue and Muhammad Osama Amin for contributing
  this improvement.

* Disabled the rsa2048-sha256 key exchange algorithm by default, as it
  requires a server to generate a new RSA key for every connection
  before authentication, allowing an unauthenticated client to consume
  significant CPU time. It can still be enabled via kex_algs. Thanks
  go to Kiseob Hong for reporting this issue and providing detailed
  analysis and measurements.

* Increased the minimum max packet size accepted from a peer when a
  channel is opened to 1024 bytes, avoiding a potential denial of
  service attack. Thanks go to Telmo Xavier for reporting this issue
  and providing detailed analysis.

* Added a limit on the size of decompressed packets, avoiding a
  potential denial of service attack where a small compressed packet
  could expand to consume a large amount of memory. Thanks go to
  Dickson Wu and Gavin Blacklock for independently reporting this
  issue, and to Dickson Wu for suggesting a fix.

* Changed handling of corrupt packets when using CBC and other ciphers
  with a non-ETM MAC to always consume a fixed amount of data and MAC
  work before reporting an error, as in OpenSSH. This prevents an
  attacker in the middle from recovering bits of plaintext, a variant
  of CVE-2008-5161. Thanks go to Fabian Bäumer for reporting this
  issue and providing proof of concept code.

* Fixed multiple additional SFTP chroot escape issues, including
  ones involving symlinks and renames, where a client could access
  files outside of a chroot'd AsyncSSH SFTP server. Thanks go to
  Eurico Nicacio, Tan Jun Wei, and GitHub users hnwg and hgrgr for
  reporting these issues and providing detailed analysis and proof
  of concept code.

* Fixed multiple additional SFTP "path traversal" issues in recursive
  and wildcard downloads, where a malicious SFTP server could use
  symlinks in the files it returned, or existing local symlinks, to
  write outside of the requested target directory. Thanks go to Jan
  Mrowiec and Adrian Korwel for reporting these issues and providing
  detailed analysis and proof of concept code.

* Added checks on the names sent by a remote SCP source, preventing a
  malicious SCP server from writing files which weren't requested
  into the destination directory. A new check_names option can be
  set to False to disable this check. Thanks go to Adrian Korwel and
  Zachariah Mithani for reporting this issue and providing proof of
  concept code.

* Fixed an issue with X.509 certificate chain validation where a peer
  could add its own trusted root CA, overriding the intended trust
  anchors. Thanks go to GitHub Security Lab for reporting this issue,
  and to GitHub user anticomputer (Bas) for manually verifying it.

* Fixed a server with rdns_lookup or UseDNS enabled to verify that a
  client's reverse DNS name resolves back to the client's address
  before using it to match "from" options in authorized_keys or
  "Match Host" config options, as in OpenSSH. Host-based
  authentication now also uses this verified name, and host key
  trust from one host-based authentication attempt no longer carries
  over to later attempts. Thanks go to GitHub user yutljp and Chris
  Purcell (L3Digital LLC) for reporting these issues.

* Fixed host and user names substituted into ProxyCommand from an
  OpenSSH config file to no longer be able to add arguments to the
  proxy command, and to reject unsafe host and user names substituted
  into RemoteCommand. Thanks go to Chris Purcell (L3Digital LLC) and
  Liam Dowd for reporting the ProxyCommand issue.

* Fixed parsing of the '=' form of ProxyCommand and RemoteCommand
  config options. Thanks go to Steve Newcomb for reporting this issue
  and suggesting a fix.

* Fixed host key revocations in known_hosts for a specific host and
  port to be honored when there's also a matching entry for the host
  without a port. Thanks go to Liam Dowd for reporting this issue.

* Fixed handling of unrecognized OpenSSH certificate extensions to
  skip their values, matching OpenSSH, so a crafted value can no
  longer be treated as granting a permission. Thanks go to Liam Dowd
  for reporting this issue and providing proof of concept code.

* Changed SSHSIG signatures to require user certificates with at
  least one principal, and to accept only SHA-2 based RSA signatures,
  matching OpenSSH and the SSHSIG specification. Thanks go to Liam
  Dowd for reporting these issues and providing proof of concept code.

* Fixed X11 forwarding to close a connection which fails cookie
  validation, rather than leaving the connection to the local X
  server open. Thanks go to Liam Dowd for reporting this issue and
  providing proof of concept code.

* Hardened the import of keys and certificates against malformed
  input, reporting all such errors as KeyImportError and avoiding
  cases where crafted input could take a very long time to process,
  blocking the event loop. Thanks go to bl4ckw4t3r (aka Manyo) for
  reporting these issues and providing proof of concept code.

* Added error checking on calls into liboqs for post-quantum key
  exchange. Thanks go to Zhang Jianhui (Jack) for reporting this
  issue and providing feedback on the fix.

* Fixed handling of a peer's first_kex_packet_follows guess to match
  RFC 4253, avoiding key exchange failures with clients such as
  Dropbear's. Thanks go to GitHub user angelusbr (Capivariano) for
  reporting this issue, providing detailed analysis, and suggesting a
  fix and unit tests.

* Fixed an issue where concurrent server connections sharing an RSA
  host key could sign with the wrong signature algorithm. Thanks go
  to Zoltan Csizmadia for reporting this issue and contributing a fix.

* Fixed authentication startup when an eager task factory is in use,
  which could cause public key authentication to hang. Thanks go to
  Joshua Brooks for reporting this issue and Muhammad Osama Amin for
  contributing a fix.

* Fixed an issue where a server whose config file used %u, such as
  in AuthorizedKeysFile, failed to start in 2.24.1.

* Suppressed deprecation warnings from newer versions of the
  cryptography package for finite field Diffie-Hellman, falling back
  to its "decrepit" module when needed. Thanks go to M. Burak YIKILMAZ
  for reporting this issue and Sarthak Shubham for contributing a fix.

* Fixed cleanup of outstanding parallel SFTP requests on cancellation
  or when an exception is raised while consuming results, such as
  from a progress handler. Thanks go to GitHub user GrzesCz for
  reporting this issue and GitHub user omrzk for contributing a fix.

* Fixed an issue where iterating over an SSHReader with "async for"
  could return an extra empty string at EOF. A soft EOF received
  when line editing is enabled now also ends an "async for" loop.

* Fixed cleanup of local port forwarding when a client disconnects
  during connection setup, and an exception when a new connection's
  peer address is unavailable. Thanks go to Sean Li for contributing
  the cleanup fix.

* Fixed a PKCS#11 session reference counting issue when key pairs
  are copied, which could close a session while keys still referred
  to it.

* Fixed forwarding and X11 listeners on Windows to fail when a port
  is already in use, rather than sharing it with another program.
  Also fixed an issue opening the Windows OpenSSH agent pipe while it
  is busy.

Release 2.24.1 (3 Oct 2026)
---------------------------

* Fixed a potential "short read/write" issue in SFTP, potentially
  requiring multiple calls to successfully read or write all the data
  an application requests. Thanks go to Landon Peng for reporting
  this issue.

* Added protection against unreasonable packet lengths when parsing
  SSH and SFTP packets, avoiding a potential denial of service attack.
  Thanks go to zhangph (GitHub user afldl) for suggesting this change.

* Added restrictions on which SSH channel requests are allowed to be
  sent more than once on a channel. Thanks go to zhangph (GitHub user
  afldl) for reporting this issue for shell/exec/subsystem requests.

* Improved error reporting of a client trying to set multiple attributes
  on a file, when some of the operations aren't supported. Thanks go to
  Kevin O'Neil for reporting this issue and helping to test this fix.

* Improved path sanitization for SCP, to protect against additional
  "path traversal" attacks. Thanks go to GitHub user jankesec for
  reporting the issue and providing a proposed fix.

* Fixed a race condition in server authentication that could result
  in the wrong username being set as the authenticated user. Thanks
  go to the OpenAI security team for reporting this issue and providing
  a suggested fix.

* Fixed a possible leak of options across authentication attempts when
  multiple authentication requests are attempted on a connection.
  Thanks go to GitHub user 0xW41th for reporting this issue and
  providing a suggested fix.

* Fixed multiple SFTP "path traversal" issues, where a malicious SFTP
  server could trick an SFTP client into writing outside of the
  requested target directory. Thanks go to Youjoon Yoon, Khizar
  Ali Shah, and GitHub user L1nq0 for reporting these issues and
  suggesting possible fixes.

* Fixed multiple SFTP chroot escape issues, where a client could read
  and write files outside of a chroot'd AsyncSSH SFTP server. Thanks
  go to GitHub user LorenzMap, Arpit Jain, and Mario Madersbacher for
  reporting these issues and suggesting possible fixes.

* Fixed revocation checking to handle the case where a host certificate
  is sent with a trusted CA but where the host key within the
  certificate is marked as revoked. Thanks go to Mohammad Thabet Hassan
  for reporting this issue.

* Fixed SSH channel receive window updates to be properly tracked
  when reading on the channel is paused. Thanks go to GitHub user
  Sumit-2004 for reporting this issue.

* Changed SSH config file username token substitution to disallow
  the username from being an empty string, avoiding a possible
  vulnerability. Thanks go to GitHub user L1nq0 for reporting this
  issue and proposing possible fixes.

* Fixed deprecation errors on des-cbc and des2-cbc ciphers.

* Added pre-commit hooks, including spell checking, and fixed various
  errors found by that. Thanks go to Waket Zheng for providing an
  initial version of this.

Release 2.24.0 (27 Jun 2026)
----------------------------

* Added support for creating and validating SSHSIG signatures, as well
  as OpenSSH "allowed signers" files.

* Added support for ML-KEM key exchange from the PyCA cryptography
  package when it is available. This avoids the need to have the
  liboqs library installed to use ML-KEM. However, liboqs is still
  required to support SNTRUP key exchange.

* Fixed an issue with handling of SSH maximum packet size when opening
  a new SSH channel, aborting with a protocol error if a peer attempts
  to set this size to 0. Thanks go to GitHub user afldl for reporting
  this issue and providing analysis and reproduction code.

* Fixed an issue with include directives in OpenSSH config files.
  Thanks go to GitHub users sethholmes and tazle for reporting this
  issue and providing analysis and a proposed fix.

Release 2.23.1 (6 Jun 2026)
---------------------------

* Fixed an SCP path traversal issue. Thanks go to Jaden Furtado for
  reporting this issue.

* Expanded previous fix to block unsafe user substitutions in server
  config. Thanks go to GitHub user cesabici-bit for reporting this
  issue.

* Fixed default value for reuse_address and reuse_port, matching
  the behavior of asyncio.create_server(). Thanks go to Alexander
  Shlemin for reporting the inconsistency.

Release 2.23.0 (8 May 2026)
---------------------------

* Added support for "Match localnetwork". Thanks go to Théophile Bastian
  for reporting this new match type, added in OpenSSH 9.4.

* Enabled support for RSA with SHA-2 signatures in ssh-agent and Pageant.
  Thanks go to GitHub user Netzvamp for reporting this.

* Changed MAC algorithm negotiation to be skipped when using AEAD ciphers.
  Thanks go to GitHub user LilleCarl for reporting this issue and
  suggesting a potential fix.

* Improved graceful termination when using ProxyCommand, waiting for
  the ProxyCommand tunnel to close when cleaning up a connection. Thanks
  go to Simon Liétar for reporting this issue and helping to investigate
  possible solutions.

* Blocked unsafe user substitutions from being used in server config.
  Thanks go to GitHub user 0xHunSec for reporting this problem and
  providing reproduction code.

* Fixed an issue with config evaluation when "Match final" was combined
  with Hostname directives. Thanks go to GitHub user commonism for
  reporting this issue and coming up with a reproducible test case and a
  potential fix.

* Fixed a resource leak in xauth support. Thanks go to GitHub user
  taovinci0 for reporting this problem and providing an initial version
  of a fix.

* Fixed issue with multi-hop ProxyJump directives in a config file
  not working correctly. Thanks go to Rémi Benoit for reporting this
  problem and providing a detailed root cause analysis.

* Fixed string encoding in SFTPName objects returned by realpath().
  Thanks go to GitHub user vivodi for reporting this and providing
  reproduction code.


Release 2.22.0 (21 Dec 2025)
----------------------------

* Added a new config option ``utf8_decode_errors`` for handling UTF-8
  decode errors when parsing certain fields in SSH packets (disconnect
  error, debug message, userauth banner, channel open failure reason,
  channel exit signal reason, and SFTP error reason). The default
  continues to behave as before, raising a ProtocolError exception,
  but this option allows invalid bytes to be removed or replaced.
  Thanks go to GitHub user Le-Syl21 for suggesting this.

* Changed config parser to ignore subdirectories and parse only plain
  files matching a glob pattern in include directives, better matching
  the behavior of other SSH implementations. Thanks go to Jacopo Nespolo
  for contributing this change.

* Improved a previous fix for a race condition which sometimes triggered
  assertion errors in SSHForwarder. Thanks go to Mike Barry for reporting
  the issue and helping to test the improved fix.

* Removed optional dependency on libnacl/libsodium for chacha20 and
  Edwards curves, now that these are available in all supported
  versions of the cryptography package.

* Updated asyncssh to use version 2 of the fido2 package, and updated
  minimum Python version to 3.10, required by that updated package.

* Fixed issue with the OpenSSL legacy provider on Windows and
  re-enabled OpenSSL use in unit tests on Windows.

* Improved "run multiple clients" example to show the hostname being
  accessed by each task.

* Added unit testing for Python 3.14 and dropped 3.8 and 3.9.

Release 2.21.1 (28 Sep 2025)
----------------------------

* Added the capability to defer invoking passphrase callback until
  an encrypted private key is actually used in a signing operation,
  rather than triggering the callback when keys are loaded. This
  will only work when a public key is provided with an encrypted
  private key either explicitly or as part of the key format (such
  as in OpenSSH's private key format).

* Improved handling of KeyboardInterrupt and task cancellation in
  SCP. Thanks go to Viktor Kertesz for reporting this issue and
  helping to understand the behavior in various versions of Python.

* Fixed the env option to support mappings other than dict. Thanks
  go to Boris Pavlovic for reporting this issue.

* Fixed a potential race condition in SSHForwarder cleanup. Thanks
  go to GitHub user misa-hase for reporting this issue and helping
  to test the fix.

Release 2.21.0 (2 May 2025)
---------------------------

* Added sparse file support for SFTP, allowing file copying which
  automatically skips over any "holes" in a source file, transferring
  only the data ranges which are actually present.

* Added support for applications to request that session, connection,
  or TUN/TAP requests arriving on an SSHServerConnection be forwarded
  out some other established SSHClientConnection. Callback methods on
  SSHServer which decide how to handle these requests can now return
  an SSHClientConnection to set up this tunneling, instead of having
  to accept the request and implement their own forwarding logic.

* Further hardened the SSH key exchange process to make AsyncSSH
  more strict when accepting messages during key exchange. Thanks
  go to Fabian Bäumer and Marcus Brinkmann for identifying potential
  issues here.

* Added support for the auth_completed callback in SSHServer to
  be either a callable or a coroutine, allowing async operations
  to be performed when user authentication completes successfully,
  prior to accepting session requests.

* Added support for the sftp_factory config argument to be either a
  callable or a coroutine, allowing async operations to be performed
  when starting up a new SFTP server session.

* Fixed a bug where the exit() method of SFTPServer didn't handle
  being declared as a coroutine. Thanks go to C. R. Oldham for
  reporting this issue.

* Improved handling of exceptions in connection_lost() callbacks.
  Exceptions in connection_lost() will now be reported in the
  debug log, but other cleanup code in AsyncSSH will continue,
  ignoring those exceptions. Thanks go to Danil Slinchuk for
  reporting this issue.

Release 2.20.0 (17 Feb 2025)
----------------------------

* Added support for specifying an explicit path when configuring
  agent forwarding. Thanks go to Aleksandr Ilin for pointing out
  that this option supports more than just a boolean value.

* Added support for environment variable expansion in SSH config,
  for options which support percent expansion.

* Added a new begin_auth callback in SSHClient, reporting the
  username being sent during SSH client authentication. This can be
  useful when the user is conditionally set via an SSH config file.

* Improved strict-kex interoperability during re-keying. Thanks go
  to GitHub user emeryalden for reporting this issue and helping
  to track down the source of the problem.

* Updated SFTP max_requests default to reduce memory usage when
  using large block sizes.

* Updated testing to add Python 3.13 and drop Python 3.7, avoiding
  deprecation warnings from the cryptography package.

* Fixed unit test issues under Windows, allowing unit tests to run
  on Windows on all supported versions of Python.

* Fixed a couple of issues with Python 3.14. Thanks go to Georg
  Sauthoff for initially reporting this.

Release 2.19.0 (12 Dec 2024)
----------------------------

* Added support for WebAuthN authentication with U2F security keys,
  allowing non-admin Windows users to use these keys for authentication.
  Previously, authentication with U2F keys worked on Windows, but only
  for admin users.

* Added support for hostname canonicalization, compatible with the
  configuration parameters used in OpenSSH, as well as support for the
  "canonical" and "final" match keywords and negation support for
  match. Thanks go to GitHub user commonism who suggested this and
  provided a proposed implementation for negation.

* Added client and server support for SFTP copy-data extension and
  a new SFTP remote_copy() function which allows data to be moved
  between two remote files without downloading and re-uploading the
  data. Thanks go to Ali Khosravi for suggesting this addition.

* Moved project metadata from setup.py to pyproject.toml. Thanks go to
  Marc Mueller for contributing this.

* Updated SSH connection to keep strong references to outstanding
  tasks, to avoid potential issues with the garbage collector while
  the connection is active. Thanks go to GitHub user Birnendampf for
  pointing out this potential issue and suggesting a simple fix.

* Fixed some issues with block_size argument in SFTP copy functions.
  Thanks go to Krzysztof Kotlenga for finding and reporting these issues.

* Fixed an import error when fido2 package wasn't available. Thanks go
  to GitHub user commonism for reporting this issue.

Release 2.18.0 (26 Oct 2024)
----------------------------

* Added support for post-quantum ML-KEM key exchange algorithms,
  interoperable with OpenSSH 9.9.

* Added support for the OpenSSH "limits" extension, allowing the
  client to query server limits such as the maximum supported read
  and write sizes. The client will automatically default to the reported
  maximum size on servers that support this extension.

* Added more ways to specify environment variables via the ``env`` option.
  Sequences of either 'key=value' strings or (key, value) tuples are now
  supported, in addition to a dict.

* Added support for getting/setting environment variables as byte strings
  on platforms which support it. Previously, only Unicode strings were
  accepted and they were always encoded on the wire using UTF-8.

* Added support for non-TCP sockets (such as a socketpair) as the ``sock``
  parameter in connect calls. Thanks go to Christian Wendt for reporting
  this problem and proposing a fix.

* Changed compression to be disabled by default to avoid it becoming a
  performance bottleneck on high-bandwidth connections. This now also
  matches the OpenSSH default.

* Improved speed of parallelized SFTP reads when read-ahead goes beyond
  the end of the file. Thanks go to Maximilian Knespel for reporting
  this issue and providing performance measurements on the code before
  and after the change.

* Improved cancellation handling during SCP transfers.

* Improved support for selecting the currently available security key
  when the application lists multiple keys to try. Thanks go to GitHub
  user zanda8893 for reporting the issue and helping to work out the
  details of the problem.

* Improved handling of reverse DNS failures in host-based authentication.
  Thanks go to GitHub user xBiggs for suggesting this change.

* Improved debug logging of byte strings with non-printable characters.

* Switched to using an executor on GSSAPI calls to avoid blocking the
  event loop.

* Fixed handling of "UserKnownHostsFile none" in config files. This
  previously caused it to use the default known hosts, rather than
  disabling known host checking.

* Fixed a runtime warning about not awaiting a coroutine in unit tests.

* Fixed a unit test failure on Windows when calling abort on a transport.

* Fixed a problem where a "MAC verification failed" error was sometimes
  sent on connection close.

* Fixed SSHClientProcess code to not raise a runtime exception when
  waiting more than once for a process to finish. Thanks go to GitHub
  user starflows for reporting this issue.

* Handled an error when attempting to import older versions of pyOpenSSL.
  Thanks go to Maximilian Knespel for reporting this issue and testing
  the fix.

* Updated simple_server example code to switch from crypt to bcrypt,
  since crypt has been removed in Python 3.13. Thanks go to Colin
  Watson for providing this update.

Release 2.17.0 (2 Sep 2024)
---------------------------

* Added support for specifying a per-connection credential store for GSSAPI
  authentication. Thanks go to GitHub user zarganum for suggesting this
  feature and proposing a detailed design.

* Fixed a regression introduced in AsyncSSH 2.15.0 which could cause
  connections to be closed with an uncaught exception when a session
  on the connection was closed. Thanks go to Wilson Conley for being
  the first to help reproduce this issue, and others who also helped
  to confirm the fix.

* Added a workaround where getaddrinfo() on some systems may return duplicate
  entries, causing bind() to fail when opening a listener. Thanks go to
  Colin Watson for reporting this issue and suggesting a fix.

* Relaxed padding length check on OpenSSH private keys to provide better
  compatibility with keys generated by PuTTYgen.

* Improved documentation on SSHClient and SSHServer classes to explain
  when they are created and their relationship to the SSHClientConnection
  and SSHServerConnection classes.

* Updated examples to use Python 3.7 and made some minor improvements.

Release 2.16.0 (17 Aug 2024)
----------------------------

* Added client and server support for the OpenSSH "hostkeys" extension.
  When using known_hosts, clients can provide a handler which will be
  called with the changes between the keys currently trusted in the
  client's known hosts and those available on the server. On the server
  side, an application can choose whether or not to enable the sending
  of this host key information. Thanks go to Matthijs Kooijman for
  getting me to take another look at how this might be supported.

* Related to the above, AsyncSSH now allows the configuration of multiple
  server host keys of the same type when the send_server_host_keys option
  is enabled. Only the first key of each type will be used in the SSH
  handshake, but the others can appear in the list of supported host keys
  for clients to begin trusting, allowing for smoother key rotation.

* Fixed logging and typing issues in SFTP high-level copy functions.
  A mix of bytes, str, and PurePath entries are now supported in places
  where a list of file paths is allowed, and the type signatures have
  been updated to reflect that the functions accept either a single
  path or a list of paths. Thanks go to GitHub user eyalgolan1337 for
  reporting these issues.

* Improved typing on SFTP listdir() function. Thanks go to Tim Stumbaugh
  for contributing this change.

* Reworked the config file parser to improve on a previous fix related
  to handling key/value pairs with an equals delimiter.

* Improved handling of ciphers deprecated in cryptography 43.0.0.
  Thanks go to Guillaume Mulocher for reporting this issue.

* Improved support for use of Windows pathnames in ProxyCommand.
  Thanks go to GitHub user chipolux for reporting this issue and
  investigating the existing OpenSSH parsing behavior.

Release 2.15.0 (3 Jul 2024)
---------------------------

* Added experimental support for tunneling of TUN/TAP network interfaces
  on Linux and macOS, allowing for either automatic packet forwarding or
  explicit reading and writing of packets sent through the tunnel by the
  application. Both callback and stream APIs are available.

* Added support for forwarding terminal size and terminal size changes
  when stdin on an SSHServerProcess is redirected to a local TTY.

* Added support for multiple tunnel/ProxyJump hosts. Thanks go to Adam
  Martin for suggesting this enhancement and proposing a solution.

* Added support for OpenSSH lsetstat SFTP extension to set attributes
  on symbolic links on platforms which support that and use it to
  improve symlink handling in the SFTP get, put, and copy methods.
  In addition, a follow_symlinks option has been added on various
  SFTPClient methods which get and set these attributes. Thanks go to
  GitHub user eyalgolan1337 for reporting this issue.

* Added support for password and passphrase arguments to be a callable
  or awaitable, called when performing authentication or loading
  encrypted private keys. Thanks go to GitHub user goblin for
  suggesting this enhancement.

* Added support for proper flow control when using AsyncFileWriter or
  StreamWriter classes to do SSH process redirection. Thanks go to Benjy
  Wiener for reporting this issue and providing feedback on the fix.

* Added is_closed() method to SSHClientConnection/SSHServerConnection to
  return whether the associated network connection is closed or not.

* Added support for setting and matching tags in OpenSSH config files.

* Added an example of using "await" in addition to "async with" when
  opening a new SSHClientConnection. Thanks go to Michael Davis for
  suggesting this added documentation.

* Improved handling of CancelledError in SCP, avoiding an issue where
  AsyncSSH could sometimes get stuck waiting for the channel to close.
  Thanks go to Max Orlov for reporting the problem and providing code
  to reproduce it.

* Fixed a regression from 2.14.1 related to rekeying an SSH connection
  when there's activity on the connection in the middle of rekeying.
  Thanks go to GitHub user eyalgolan1337 for helping to narrow down
  this problem and test the fix.

* Fixed a problem with process redirection when a close is received
  without a preceding EOF. Thanks go to GitHub user xuoguoto who helped
  to provide sample scripts and ran tests to help track this down.

* Fixed the processing of paths in SFTP client symlink requests. Thanks
  go to André Glüpker for reporting the problem and providing test code
  to demonstrate it.

* Fixed an OpenSSH config file parsing issue. Thanks go to Siddh Raman
  Pant for reporting this issue.

* Worked around a bug in a user auth banner generated by the cryptlib
  library. Thanks go to GitHub user mmayomoar for reporting this issue
  and suggesting a fix.

Release 2.14.2 (18 Dec 2023)
----------------------------

* Implemented "strict kex" support and other countermeasures to
  protect against the Terrapin Attack described in `CVE-2023-48795
  <https://github.com/advisories/GHSA-hfmc-7525-mj55>`_. Thanks once
  again go to Fabian Bäumer, Marcus Brinkmann, and Jörg Schwenk for
  identifying and reporting this vulnerability and providing detailed
  analysis and suggestions about proposed fixes.

* Fixed config parser to properly handle an optional equals delimiter in all
  config arguments. Thanks go to Fawaz Orabi for reporting this issue.

* Fixed TCP send error handling to avoid race condition when receiving
  incoming disconnect message.

* Improved type signature in SSHConnection async context manager. Thanks
  go to Pieter-Jan Briers for providing this.

Release 2.14.1 (8 Nov 2023)
---------------------------

* Hardened AsyncSSH state machine against potential message
  injection attacks, described in more detail in `CVE-2023-46445
  <https://github.com/advisories/GHSA-cfc2-wr2v-gxm5>`_ and `CVE-2023-46446
  <https://github.com/advisories/GHSA-c35q-ffpf-5qpm>`_. Thanks go to
  Fabian Bäumer, Marcus Brinkmann, and Jörg Schwenk for identifying
  and reporting these vulnerabilities and providing detailed analysis
  and suggestions about the proposed fixes.

* Added support for passing in a regex in readuntil in SSHReader,
  contributed by Oded Engel.

* Added support for get_addresses() and get_port() methods on
  SSHAcceptor. Thanks go to Allison Karlitskaya for suggesting
  this feature.

* Fixed an issue with AsyncFileWriter potentially writing data
  out of order. Thanks go to Chan Chun Wai for reporting this
  issue and providing code to reproduce it.

* Updated testing to include Python 3.12.

* Updated readthedocs integration to use YAML config file.

Release 2.14.0 (30 Sep 2023)
----------------------------

* Added support for a new accept_handler argument when setting up
  local port forwarding, allowing the client host and port to be
  validated and/or logged for each new forwarded connection. An
  accept handler can also be returned from the server_requested
  function to provide this functionality when acting as a server.
  Thanks go to GitHub user zgxkbtl for suggesting this feature.

* Added an option to disable expensive RSA private key checks when
  using OpenSSL 3.x. Functions that read private keys have been
  modified to include a new unsafe_skip_rsa_key_validation argument
  which can be used to avoid these additional checks, if you are
  loading keys from a trusted source.

* Added host information into AsyncSSH exceptions when host key
  validation fails, and a few other improvements related to X.509
  certificate validation errors. Thanks go to Peter Moore for
  suggesting this and providing an example.

* Fixed a regression which prevented keys loaded into an SSH agent
  with a certificate from working correctly beginning in AsyncSSH
  after version 2.5.0. Thanks go to GitHub user htol for reporting
  this issue and suggesting the commit which caused the problem.

* Fixed an issue which was triggering an internal exception when
  shutting down server sessions with the line editor enabled which
  could cause some output to be lost on exit, especially when running
  on Windows. Thanks go to GitHub user jerrbe for reporting this issue.

* Fixed an issue in a unit test seen in Python 3.12 beta. Thanks go
  to Georg Sauthoff for providing this fix.

* Fixed a documentation error in SSHClientConnectionOptions and
  SSHServerConnectionOptions. Thanks go to GitHub user bowenerchen
  for reporting this issue.

Release 2.13.2 (21 Jun 2023)
----------------------------

* Fixed an issue with host-based authentication when using proxy_command,
  allowing it to be used if the caller explicitly specifies client_host.
  Thanks go to GitHub user yuqingm7 for reporting this issue.

* Improved handling of signature algorithms for OpenSSH certificates
  so that RSA SHA-2 signatures will work with both older and newer
  versions of OpenSSH.

* Worked around an issue with some Cisco SSH implementations generating
  invalid "ignore" packets. Thanks go to Jost Luebbe for reporting and
  helping to debug this issue.

* Fixed unit tests to avoid errors when cryptography's version of
  OpenSSL disables support for SHA-1 signatures.

* Fixed unit tests to avoid errors when the filesystem enforces that
  filenames be valid UTF-8 strings. Thanks go to Robert Schütz and
  Martin Weinelt for reporting this issue.

* Added documentation about which config options apply when passing
  a string as a tunnel argument.

Release 2.13.1 (18 Feb 2023)
----------------------------

* Updated type definitions for mypy 1.0.0, removing a dependency on
  implicit Optional types, and working around an issue that could
  trigger a mypy internal error.

* Updated unit tests to avoid calculation of SHA-1 signatures, which
  are no longer allowed in cryptography 39.0.0.

Release 2.13.0 (27 Dec 2022)
----------------------------

* Updated testing and coverage to drop Python 3.6 and add Python 3.11.
  Thanks go to GitHub user hexchain for maintaining the GitHub workflows
  supporting this!

* Added new "recv_eof" option to not pass an EOF from a channel to a
  redirected target, allowing output from multiple SSH sessions to be
  sent and mixed with other direct output to that target. This is meant
  to be similar to the existing "send_eof" option which controls whether
  EOF on a redirect source is passed through to the SSH channel. Thanks
  go to Stuart Reynolds for inspiring this idea.

* Added new methods to make it easy to perform forwarding between TCP
  ports and UNIX domain sockets. Thanks go to Alex Rogozhnikov for
  suggesting this use case.

* Added a workaround for a problem seen on a Huawei SFTP server where
  it sends an invalid combination of file attribute flags. In cases where
  the flags are otherwise valid and the right amount of attribute data is
  available, AsyncSSH will ignore the invalid flags and proceed.

* Fixed an issue with copying files to SFTP servers that don't support
  random access I/O. The potential to trigger this failure goes back
  several releases, but a change in AsyncSSH 2.12 made out-of-order writes
  much more likely. This fix returns AsyncSSH to its previous behavior
  where out-of-order writes are unlikely even when taking advantage of
  parallel reads. Thanks go to Patrik Lindgren and Stefan Walkner for
  reporting this issue and helping to identify the source of the problem.

* Fixed an issue when requesting remote port forwarding on a dynamically
  allocated port. Thanks go to Daniel Shimon for reporting this and
  proposing a fix.

* Fixed an issue where readexactly could block indefinitely when a signal
  is delivered in the stream before the requested number of bytes are
  available. Thanks go to Artem Bezborodko for reporting this and
  providing a fix.

* Fixed an interoperability issue with OpenSSH when using SSH certificates
  with RSA keys with a SHA-2 signature. Thanks go to Łukasz Siudut for
  reporting this.

* Fixed an issue with handling "None" in ProxyCommand, GlobalKnownHostsFile,
  and UserKnownHostsFile config file options. Thanks go to GitHub user
  dtrifiro for reporting this issue and suggesting a fix.

Release 2.12.0 (10 Aug 2022)
----------------------------

* Added top-level functions run_client() and run_server() which allow
  you to begin running an SSH client or server on an already-connected
  socket. This capability is also available via a new "sock" argument
  in the existing connect(), connect_reverse(), get_server_host_key(),
  and get_server_auth_methods() functions.

* Added "sock" argument to listen() and listen_reverse() functions
  which takes an already-bound listening socket instead of a host
  and port to bind a new socket to.

* Added support for forwarding break, signal, and terminal size updates
  when redirection of stdin is set up between two SSHProcess instances.

* Added support for sntrup761x25519-sha512@openssh.com post-quantum
  key exchange algorithm. For this to be available, the Open Quantum
  Safe (liboqs) dynamic library must be installed.

* Added "sig_alg" argument to set a signature algorithm when creating
  OpenSSH certificates, allowing a choice between ssh-rsa, rsa-sha2-256,
  and rsa-sha2-512 for certificates signed by RSA keys.

* Added new read_parallel() method in SFTPClientFile which allows
  parallel reads to be performed from a remote file, delivering
  incremental results as these reads complete. Previously, large
  reads would automatically be parallelized, but a result was only
  returned after all reads completed.

* Added definition of __all__ for public symbols in AsyncSSH to make
  pyright autocompletion work better. Thanks go to Nicolas Riebesel
  for providing this change.

* Updated SFTP and SCP glob and copy functions to use scandir() instead
  of listdir() to improve efficiency.

* Updated default for "ignore_encrypted" client connection option to
  ignore encrypted keys specified in an OpenSSH config file when no
  passphrase is provided, similar to what was previously done for
  keys with default names.

* Fixed an issue when using an SSH agent with RSA keys and an X.509
  certificate while requesting SHA-2 signatures.

* Fixed an issue with use of expanduser() in unit tests on newer versions
  of Python. Thanks go to Georg Sauthoff for providing an initial version
  of this fix.

* Fixed an issue with fallback to a Pageant agent not working properly
  on Windows when no agent_path or SSH_AUTH_SOCK was set.

* Fixed improper escaping in readuntil(), causing certain punctuation in
  separator to not match properly. Thanks go to Github user MazokuMaxy
  for reporting this issue.

* Fixed the connection close handler to properly mark channels as fully
  closed when the peer unexpectedly closes the connection, allowing
  exceptions to fire if an application continues to try and use
  the channel. Thanks go to Taha Jahangir for reporting this issue and
  suggesting a possible fix.

* Eliminated unit testing against OpenSSH for tests involving DSA and
  RSA keys using SHA-1 signatures, since this support is being dropped
  in some distributions of OpenSSH. These tests are still performed, but
  using only AsyncSSH code. Thanks go to Ken Dreyer and Georg Sauthoff
  for reporting this issue and helping me to reproduce it.

Release 2.11.0 (4 Jun 2022)
---------------------------

* Made a number of improvements in SFTP glob support, with thanks to
  Github user LuckyDams for all the help working out these changes!

  * Added a new glob_sftpname() method which returns glob matches
    together with attribute information, avoiding the need for a
    caller to make separate calls to stat() on the returned results.
  * Switched from listdir() to scandir() to reduce the number of
    stat() operations required while finding matches.
  * Added code to remove duplicates when glob() is called with
    multiple patterns that match the same path.
  * Added a cache of directory listing and stat results to improve
    performance when matching patterns with overlapping paths.
  * Fixed an "index out of range" bug in recursive glob matching
    and aligned it better with results returned by UNIX shells.
  * Changed matching to ignore inaccessible or non-existent paths
    in a glob pattern, to allow accessible paths to be fully
    explored before returning an error. The error handler will now
    be called only if a pattern results in no matches, or if a more
    serious error occurs while scanning.

* Changed SFTP makedirs() method to work better in cases where parts of
  requested path already exist but don't allow read access. As long as
  the entire path can be created, makedirs() will succeed, even if some
  directories on the path don't allow their contents to be read. Thanks
  go to Peter Rowlands for providing this fix.

* Replaced custom Diffie Hellman implementation in AsyncSSH with the
  one in the cryptography package, resulting in an over 10x speedup.
  Thanks go to Github user iwanb for suggesting this change.

* Fixed AsyncSSH to re-acquire GSS credentials when performing key
  renegotiation to avoid expired credentials on long-lived connections.
  Thanks go to Github user PromyLOPh for pointing out this issue and
  suggesting a fix.

* Fixed GSS MIC to work properly with GSS key exchange when AsyncSSH
  is running as a server. This was previously fixed on the client side,
  but a similar fix for the server was missed.

* Changed connection timeout unit tests to work better in environments
  where a firewall is present. Thanks go to Stefano Rivera for
  reporting this issue.

* Improved unit tests of Windows SSPI GSSAPI module.

* Improved speed of unit tests by reducing the number of key generation
  calls. RSA key generation in particular has gotten much more expensive
  in OpenSSL 3.

Release 2.10.1 (16 Apr 2022)
----------------------------

* Added a workaround for a bug in dropbear which can improperly reject
  full-sized data packets when compression is enabled. Thanks go to
  Matti Niemenmaa for reporting this issue and helping to reproduce it.

* Added support for "Match Exec" in config files and updated AsyncSSH
  API calls to do config parsing in an executor to avoid blocking the
  event loop if a "Match Exec" command doesn't return immediately.

* Fixed an issue where settings associated with server channels set
  when creating a listener rather than at the time a new channel is
  opened were not always being applied correctly.

* Fixed config file handling to be more consistent with OpenSSH, making
  all relative paths be evaluated relative to ~/.ssh and allowing
  references to config file patterns which don't match anything to only
  trigger a debug message rather than an error. Thanks go to Caleb Ho
  for reporting this issue!

* Updated minimum required version of cryptography package to 3.1, to
  allow calls to it to be made without passing in a "backend" argument.
  This was missed back in the 2.9 release. Thanks go to Github users
  sebby97 and JavaScriptDude for reporting this issue!

Release 2.10.0 (26 Mar 2022)
----------------------------

* Added new get_server_auth_methods() function which returns the set
  of auth methods available for a given user and SSH server.

* Added support for new line_echo argument when creating a server
  channel which controls whether input in the line editor is echoed
  to the output immediately or under the control of the application,
  allowing more control over the ordering of input and output.

* Added explicit support for RSA SHA-2 certificate algorithms.
  Previously, SHA-2 signatures were supported using the original
  ssh-rsa-cert-v01@openssh.com algorithm name, but recent versions
  of SSH now disable this algorithm by default, so the new SHA-2
  algorithm names need to be advertised for SHA-2 signatures to
  work when using OpenSSH certificates.

* Improved handling of config file loading when options argument is
  used, allowing config loading to be overridden at connect() time
  even if the options passed in referenced a config file.

* Improved speed of unit tests by avoiding some network timeouts
  when connecting to invalid addresses.

* Merged GitHub workflows contributed by GitHub user hexchain to
  run unit tests and collect code coverage information on multiple
  platforms and Python versions. Thanks so much for this work!

* Fixed issue with GSS auth unit tests hanging on Windows.

* Fixed issue with known_hosts matching when ProxyJump is being used.
  Thanks go to GitHub user velavokr for reporting this and helping
  to debug it.

* Fixed type annotations for SFTP client and server open methods.
  Thanks go to Marat Sharafutdinov for reporting this!

Release 2.9.0 (23 Jan 2022)
---------------------------

* Added mypy-compatible type annotations to all AsyncSSH modules, and a
  "py.typed" file to signal that annotations are now available for this
  package.

* Added experimental support for SFTP versions 4-6. While AsyncSSH still
  defaults to only advertising version 3 when acting as both a client and
  a server, applications can explicitly enable support for later versions,
  which will be used if both ends of the connection agree. Not all features
  are fully supported, but a number of useful enhancements are now
  available, including users and groups specified by name, higher
  resolution timestamps, and more granular error reporting.

* Updated documentation to make it clear that keys from a PKCS11 provider
  or ssh-agent will be used even when client_keys is specified, unless
  those sources are explicitly disabled.

* Improved handling of task cancellation in AsyncSSH to avoid triggering
  an error of "Future exception was never retrieved". Thanks go to Krzysztof
  Kotlenga for reporting this issue and providing test code to reliably
  reproduce it.

* Changed implementation of OpenSSH keepalive handler to improve
  interoperability with servers which don't expect a "success" response
  when this message is sent.

Release 2.8.1 (8 Nov 2021)
--------------------------

* Fixed a regression in handling of the passphrase argument used to
  decrypt private keys.

Release 2.8.0 (3 Nov 2021)
--------------------------

* Added new connect_timeout option to set a timeout which includes the
  time taken to open an outbound TCP connection, allowing connections
  to be aborted without waiting for the default socket connect timeout.
  The existing login_timeout option only applies after the TCP connection
  was established, so it could not be used for this. The support for the
  ConnectTimeout config file option has also been updated to use this new
  capability, making it more consistent with OpenSSH's behavior.

* Added the ability for the passphrase argument specified in a connect
  call to be used to decrypt keys used to connect to bastion hosts.
  Previously, this argument was only applied when making a connection
  to the main host and encrypted keys could only be used when they
  were loaded separately.

* Updated AsyncSSH's "Record" class to make it more IDE-friendly when
  it comes to things like auto-completion. This class is used as a base
  class for SSHCompletedProcess and various SFTP attribute classes.
  Thanks go to Github user zentarim for suggesting this improvement.

* Fixed a potential uncaught exception when handling forwarded connections
  which are immediately closed by a peer.

Release 2.7.2 (15 Sep 2021)
---------------------------

* Fixed a regression related to server host key selection when attempting
  to use a leading '+' to add algorithms to the front of the default list.

* Fixed logging to properly handle SFTPName objects with string filenames.

* Fixed SSH_EXT_INFO to only be sent after the first key exchange.


Release 2.7.1 (6 Sep 2021)
--------------------------

* Added an option to allow encrypted keys to be ignored when no passphrase
  is set. This behavior previously happened by default when loading keys
  from default locations, but now this option to load_keypairs() can be
  specified when loading any set of keys.

* Changed loading of default keys to automatically skip key types which
  aren't supported due to missing dependencies.

* Added the ability to specify "default" for server_host_key_algs, as
  a way for a client to request that its full set of default algorithms
  be advertised to the server, rather than just the algorithms matching
  keys in the client's known hosts list. Thanks go to Manfred Kaiser
  for suggesting this improvement.

* Added support for tilde-expansion in the config file "include"
  directive. Thanks go to Zack Cerza for reporting this and suggesting
  a fix.

* Improved interoperability of AsyncSSH SOCKS listener by sending a zero
  address rather than an empty hostname in the SOCKS CONNECT response.
  Thanks go to Github user juouy for reporting this and suggesting a fix.

* Fixed a couple of issues related to sending SSH_EXT_INFO messages.

* Fixed an issue with using SSHAcceptor as an async context manager.
  Thanks go to Paulo Costa for reporting this.

* Fixed an issue where a tunnel wasn't always cleaned up properly when
  creating a remote listener.

* Improved handling of connection drops, avoiding exceptions from being
  raised in some cases when the transport is abruptly closed.

* Made AsyncSSH SFTP support more tolerant of file permission values with
  undefined bits set. Thanks go to GitHub user ccwufu for reporting this.

* Added some missing key exchange algorithms in the AsyncSSH documentation.
  Thanks go to Jeremy Norris for noticing and reporting this.

* Added support for running AsyncSSH unit tests on systems with OpenSSL
  3.0 installed. Thanks go to Ken Dreyer for raising this issue and
  pointing out the new OpenSSL "provider" support for legacy algorithms.

Release 2.7.0 (19 Jun 2021)
---------------------------

* Added support for the ProxyCommand config file option and a
  corresponding proxy_command argument in the SSH connection options,
  allowing a subprocess to be used to make the connection to the SSH
  server. When the config option is used, it should be fully compatible
  with OpenSSH percent expansion in the command to run.

* Added support for accessing terminal information as properties in the
  SSHServerProcess class. As part of this change, both the environment
  and terminal modes are now available as read-only mappings. Thanks
  again to velavokr for suggesting this and submitting a PR with a
  proposed version of the change.

* Fixed terminal information passed to pty_requested() callback to
  properly reflect requested terminal type, size, and modes. Thanks go
  to velavokr for reporting this issue and proposing a fix.

* Fixed an edge case where a connection object might not be cleaned up
  properly if the connection request was cancelled before it was fully
  established.

* Fixed an issue where some unit tests weren't properly closing
  connection objects before exiting.

Release 2.6.0 (1 May 2021)
--------------------------

* Added support for the HostKeyAlias client config option and a
  corresponding host_key_alias option, allowing known_hosts lookups
  and host certificate validation to be done against a different
  hostname than what is used to make the connection. Thanks go to
  Pritam Baral for contributing this feature!

* Added the capability to specify client channel options as connection
  options, allowing them to be set in a connect() call or as values in
  SSHClientConnectionOptions. These values will act as defaults for
  any sessions opened on the connection but can still be overridden
  via arguments in the create_session() call.

* Added support for dynamically updating SSH options set up in a
  listen() or listen_reverse() call. A new SSHAcceptor class is now
  returned by these calls which has an update() method which takes
  the same keyword arguments as SSHClientConnectionOptions or
  SSHServerConnectionOptions, allowing you to update any of the
  options on an existing listener except those involved in setting
  up the listening sockets themselves. Updates will apply to future
  connections accepted by that listener.

* Added support for a number of algorithms supported by the ssh.com
  Tectia SSH client/server:

    Key exchange:

      | diffie-hellman-group14-sha256\@ssh.com (enabled by default)

      | diffie-hellman-group14-sha224\@ssh.com (available but not default)
      | diffie-hellman-group15-sha256\@ssh.com
      | diffie-hellman-group15-sha384\@ssh.com
      | diffie-hellman-group16-sha384\@ssh.com
      | diffie-hellman-group16-sha512\@ssh.com
      | diffie-hellman-group18-sha512\@ssh.com

    HMAC:

      | hmac-sha256-2\@ssh.com     (all enabled by default)
      | hmac-sha224\@ssh.com
      | hmac-sha256\@ssh.com
      | hmac-sha384\@ssh.com
      | hmac-sha512\@ssh.com

    RSA public key algorithms:

      | ssh-rsa-sha224\@ssh.com    (all enabled by default)
      | ssh-rsa-sha256\@ssh.com
      | ssh-rsa-sha384\@ssh.com
      | ssh-rsa-sha512\@ssh.com

    Encryption:

      | seed-cbc\@ssh.com          (available but not default)

* Added a new 'ignore-failure' value to the x11_forwarding argument in
  create_session(). When specified, AsyncSSH will attempt to set up X11
  forwarding but ignore failures, behaving as if forwarding was never
  requested instead of raising a ConnectionOpenError.

* Extended support for replacing certificates in an SSHKeyPair, allowing
  alternate certificates to be used with SSH agent and PKCS11 keys. This
  provides a way to use X.509 certificates with an SSH agent key or
  OpenSSH certificates with a PKCS11 key.

* Extended the config file parser to support '=' as a delimiter between
  keywords and arguments. While this syntax appears to be rarely used,
  it is supported by OpenSSH.

* Updated Fido2 support to use version 0.9.1 of the fido2 package,
  which included some changes that were not backward compatible with
  0.8.1.

* Fixed problem with setting config options with percent substitutions
  to 'none'. Percent substitution should not be performed in this case.
  Thanks go to Yuqing Miao for finding and reporting this issue!

* Fixed return type of filenames in SFTPClient scandir() and readlink()
  when the argument passed in is a Path value. Previously, the return
  value in this case was bytes, but that was only meant to apply when the
  input argument was passed as bytes.

* Fixed a race condition related to closing a channel before it is fully
  open, preventing a client from potentially hanging forever if a
  session was closed while the client was still attempting to request a
  PTY or make other requests as part of opening the session.

* Fixed a potential race condition related to making parallel calls to
  SFTPClient makedirs() which try to create the same directory or a
  common parent directory.

* Fixed RFC 4716 parser to allow colons in header values.

* Improved error message when AsyncSSH is unable to get the local
  username on a client. Thanks go to Matthew Plachter for reporting
  this issue.

Release 2.5.0 (23 Dec 2020)
---------------------------

* Added support for limiting which identities in an SSH agent will be
  used when making a connection, via a new "agent_identities" config
  option. This change also adds compatibility with the OpenSSH config
  file option "IdentitiesOnly".

* Added support for including Subject Key Identifier and Authority Key
  Identifier extensions in generated X.509 certificates to better comply
  with RFC 5280.

* Added support for makedirs() and rmtree() methods in the AsyncSSH
  SFTP client, as well as a new scandir() method which returns an async
  iterator to more efficiently process very large directories. Thanks
  go to Joseph Ernest for suggesting these improvements.

* Significantly reworked AsyncSSH line editor support to improve its
  performance by several orders of magnitude on long input lines, and
  added a configurable maximum line length when the editor is in use to
  avoid potential denial-of-service attacks. This limit defaults to
  1024 bytes, but with the improvements it can reasonably handle lines
  which are megabytes in size if needed.

* Changed AsyncSSH to allow SSH agent identities to still be used when
  an explicit list of client keys is specified, for better compatibility
  with OpenSSH. The previous behavior can still be achieved by explicitly
  setting the agent_path option to None when setting client_keys.

* Changed AsyncSSH to enforce a limit of 1024 characters on usernames
  when acting as a server to avoid a potential denial-of-service issue
  related to SASLprep username normalization.

* Changed SCP implementation to explicitly yield to other coroutines
  when sending a large file to better share an event loop.

* Fixed a few potential race conditions related to cleanup of objects
  during connection close. Thanks go to Thomas Léveil for reporting one
  of these places and suggesting a fix.

* Re-applied a previous fix which was unintentionally lost to allow
  Pageant to be used by default on Windows.

Release 2.4.2 (11 Sep 2020)
---------------------------

* Fixed a potential race condition when receiving EOF right after a
  channel is opened. Thanks go to Alex Shafer for reporting this and
  helping to track down the root cause.

* Fixed a couple of issues related to the error_handler and
  progress_handler callbacks in AsyncSSH SFTP/SCP. Thanks go to
  geraldnj for noticing and reporting these.

* Fixed a couple of issues related to using pathlib objects with
  AsyncSSH SCP.

Release 2.4.1 (5 Sep 2020)
--------------------------

* Fixed SCP server to send back an exit status when closing the SSH
  channel, since the OpenSSH scp client returns this status to the
  shell which executed it. Thanks go to girtsf for catching this.

* Fixed listeners created by forward_local_port(), forward_local_path(),
  and forward_socks() to automatically close when the SSH connection
  closes, unblocking any wait_closed() calls which are in progress.
  Thanks go to rmawatson for catching this.

* Fixed a potential exception that could trigger when the SSH
  connection is closed while authentication is in progress.

* Fixed tunnel connect code to properly clean up an implicitly created
  tunnel when a failure occurs in trying to open a connection over
  that tunnel.

Release 2.4.0 (29 Aug 2020)
---------------------------

* Added support for accessing keys through a PKCS#11 provider, allowing
  keys on PIV security tokens to be used directly by AsyncSSH without
  the need to run an SSH agent. X.509 certificates can also be retrieved
  from the security token and used with SSH servers which support that.

* Added support for using Ed25519 and Ed448 keys in X.509 certificates,
  and the corresponding SSH certificate and signature algorithms.
  Certificates can use these keys as either subject keys or signing keys,
  and certificates can be generated by either AsyncSSH or by OpenSSL
  version 1.1.1 or later.

* Added support for feed_data() and feed_eof() methods in SSHReader,
  mirroring methods of the same name in asyncio's StreamReader to
  improve interoperability between the two APIs. Thanks go to Mikhail
  Terekhov for suggesting this and providing an example implementation.

* Updated unit tests to test interoperability with OpenSSL 1.1.1 when
  reading and writing Ed25519 and Ed448 public and private key files.
  Previously, due to lack of support in OpenSSL, AsyncSSH could only
  test against OpenSSH, and only in OpenSSH key formats. With OpenSSL
  1.1.1, testing is now also done using PKCS#8 format.

* Fixed config file parser to properly ignore all comment lines, even
  if the lines contain unbalanced quotes.

* Removed a note about the lack of a timeout parameter in the AsyncSSH
  connect() method, now that it supports a login_timeout argument.
  Thanks go to Tomasz Drożdż for catching this.

Release 2.3.0 (12 Jul 2020)
---------------------------

* Added initial support for reading configuration from OpenSSH-compatible
  config files, when present. Both client and server configuration files
  are supported, but not all config options are supported. See the
  AsyncSSH documentation for the latest list of what client and server
  options are supported, as well as what match conditions and percent
  substitutions are understood.

* Added support for the concept of only a subset of supported algorithms
  being enabled by default, and for the ability to use wildcards when
  specifying algorithm names. Also, OpenSSH's syntax of prefixing the
  list with '^', '+', or '-' is supported for incrementally adjusting
  the list of algorithms starting from the default set.

* Added support for specifying a preferred list of client authentication
  methods, in order of preference. Previously, the order of preference
  was hard-coded into AsyncSSH.

* Added the ability to use AsyncSSH's "password" argument on servers
  which are using keyboard-interactive authentication to prompt for a
  "passcode". Previously, this was only supported when the prompt was
  for a "password".

* Added support for providing separate lists of private keys and
  certificates, rather than requiring them to be specified together as
  a tuple. When this new option is used, AsyncSSH will automatically
  associate the private keys with their corresponding certificates if
  matching certificates are present in the list.

* Added support for the "known_hosts" argument to accept a list of known
  host files, rather than just a single file. Known hosts can also be
  specified using the GlobalKnownHostsFile and UserKnownHostsFile config
  file options, each of which can take multiple filenames.

* Added new "request_tty" option to provide finer grained control over
  whether AsyncSSH will request a TTY when opening new sessions. The
  default is to still tie this to whether a "term_type" is specified,
  but now that can be overridden. Supported options of "yes", "no",
  "force", and "auto" match the values supported by OpenSSH.

* Added new "rdns_lookup" option to control whether the server does a
  reverse DNS lookup of client addresses to allow matching of clients based
  on hostname in authorized keys and config files. When this option
  is disabled (the default), matches can only be based on client IP.

* Added new "send_env" argument when opening a session to forward local
  environment variables using their existing values, augmenting the
  "env" argument that lets you specify remote environment variables to
  set and their corresponding values.

* Added new "tcp_keepalive" option to control whether TCP-level
  keepalives are enabled or not on SSH connections. Previously, TCP
  keepalives were enabled unconditionally and this is still the default,
  but the new option provides a way to disable them.

* Added support for sending and parsing client EXT_INFO messages, and
  for sending the "global-requests-ok" option in these messages when
  AsyncSSH is acting as a client.

* Added support for '~' home directory expansion when
  specifying arguments which contain filenames.

* Added support for time intervals and byte counts to optionally be
  specified as string values with units, allowing for values such as
  "1.5h" or "1h30m" instead of having to specify that as 5400 seconds.
  Similarly, a byte count of "1g" can be passed to indicate 1 gigabyte,
  rather than specifying 1073741824 bytes.

* Enhanced logging to report lists of sent and received algorithms when
  no matching algorithm is found. Thanks go to Jeremy Schulman for
  suggesting this.

* Fixed an interoperability issue with PKIXSSH when attempting to use
  X.509 certificates with a signature algorithm of "x509v3-rsa2048-sha256".

* Fixed an issue with some links not working in the ReadTheDocs sidebar.
  Thanks go to Christoph Giese for reporting this issue.

* Fixed keepalive handler to avoid leaking a timer object in some cases.
  Thanks go to Tom van Neerijnen for reporting this issue.

Release 2.2.1 (18 Apr 2020)
---------------------------

* Added optional timeout parameter to SSHClientProcess.wait() and
  SSHClientConnection.run() methods.

* Created subclasses for SFTPError exceptions, allowing applications
  to more easily have distinct exception handling for different errors.

* Fixed an issue in SFTP parallel I/O related to handling low-level
  connection failures. Thanks go to Mikhail Terekhov for reporting
  this issue.

* Fixed an issue with SFTP file copy where a local file could sometimes
  be left open if an attempt to close a remote file failed.

* Fixed an issue in the handling of boolean return values when
  SSHServer.server_requested() returns a coroutine. Thanks go to
  Tom van Neerijnen for contributing this fix.

* Fixed an issue with passing tuples to the SFTP copy functions. Thanks
  go to Marc Gagné for reporting this and doing the initial analysis.

Release 2.2.0 (29 Feb 2020)
---------------------------

* Added support for U2F/FIDO2 security keys, with the following capabilities:

  * ECDSA (NISTP256) and Ed25519 key algorithms
  * Key generation, including control over the application and user the
    key is associated with and whether touch is required when using the key
  * Certificate generation, both as a key being signed and a CA key
  * Resident keys, allowing security keys to be used on multiple machines
    without any information being stored outside of the key
  * Access to and management of keys loaded in an OpenSSH ssh-agent
  * Support for both user and host keys and certificates
  * Support for "no-touch-required" option in authorized_keys files
  * Support for "no-touch-required" option in OpenSSH certificates
  * Compatibility with security key support added in OpenSSH version 8.2

* Added login timeout client option and limits on the length and number
  of banner lines AsyncSSH will accept prior to the SSH version header.

* Improved load_keypairs() to read public key files, confirming that they
  are consistent with their associated private key when they are present.

* Fixed issues in the SCP server related to handling filenames with spaces.

* Fixed an issue with resuming reading after readuntil() returns an
  incomplete read.

* Fixed a potential issue related to asyncio not reporting sockname/peername
  when a connection is closed immediately after it is opened.

* Made SSHConnection a subclass of asyncio.Protocol to please type checkers.

Release 2.1.0 (30 Nov 2019)
---------------------------

* Added support in the SSHProcess redirect mechanism to accept asyncio
  StreamReader and StreamWriter objects, allowing asyncio streams to
  be plugged in as stdin/stdout/stderr in an SSHProcess.

* Added support for key handlers in the AsyncSSH line editor to trigger
  signals being delivered when certain "hot keys" are hit while reading
  input.

* Improved cleanup of unreturned connection objects when an error occurs
  or the connection request is canceled or times out.

* Improved cleanup of SSH agent client objects to avoid triggering a false
  positive warning in Python 3.8.

* Added an example to the documentation for how to create reverse-direction
  SSH client and server connections.

* Made check of session objects against None explicit to avoid confusion
  on user-defined sessions that implement __len__ or __bool__. Thanks go
  to Lars-Dominik Braun for contributing this improvement!

Release 2.0.1 (2 Nov 2019)
--------------------------

* Some API changes which should have been included in the 2.0.0 release
  were missed. This release corrects that, but means that additional
  changes may be needed in applications moving to 2.0.1. This should
  hopefully be the last of such changes, but if any other issues are
  discovered, additional changes will be limited to 2.0.x patch releases
  and the API will stabilize again in the AsyncSSH 2.1 release. See the
  next bullet for details about the additional incompatible change.

* To be consistent with other connect and listen functions, all methods
  on SSHClientConnection which previously returned None on listen
  failures have been changed to raise an exception instead. A new
  ChannelListenError exception will now be raised when an SSH server
  returns failure on a request to open a remote listener. This change
  affects the following SSHClientConnection methods: create_server,
  create_unix_server, start_server, start_unix_server,
  forward_remote_port, and forward_remote_path.

* Restored the ability for SSHListener objects to be used as async
  context managers. This previously worked in AsyncSSH 1.x and was
  unintentionally broken in AsyncSSH 2.0.0.

* Added support for a number of additional functions to be called from
  within an "async with" statement. These functions already returned
  objects capable of being async context managers, but were not decorated
  to allow them to be directly called from within "async with". This
  change applies to the top level functions create_server, listen, and
  listen_reverse and the SSHClientConnection methods create_server,
  create_unix_server, start_server, start_unix_server, forward_local_port,
  forward_local_path, forward_remote_port, forward_remote_path,
  listen_ssh, and listen_reverse_ssh.

* Fixed a couple of issues in loading OpenSSH-format certificates which
  were missing a trailing newline.

* Changed load_certificates() to allow multiple certificates to be loaded
  from a single byte string argument, making it more consistent with
  how load_certificates() works when reading from a file.

Release 2.0.0 (26 Oct 2019)
---------------------------

* NEW MAJOR VERSION: See below for potentially incompatible changes.

* Updated AsyncSSH to use the modern async/await syntax internally,
  now requiring Python 3.6 or later. Those wishing to use AsyncSSH on
  Python 3.4 or 3.5 should stick to the AsyncSSH 1.x releases.

* Changed first argument of SFTPServer constructor from an
  SSHServerConnection (conn) to an SSHServerChannel (chan) to allow
  custom SFTP server implementations to access environment variables
  set on the channel that SFTP is run over. Applications which subclass
  the SFTPServer class and implement an __init__ method will need to be
  updated to account for this change and pass the new argument through
  to the SFTPServer parent class. If the subclass has no __init__ and
  just uses the connection, channel, and env properties of SFTPServer
  to access this information, no changes should be required.

* Removed deprecated "session_encoding" and "session_errors" arguments
  from create_server() and listen() functions. These arguments were
  renamed to "encoding" and "errors" back in version 1.16.0 to be
  consistent with other AsyncSSH APIs.

* Removed get_environment(), get_command(), and get_subsystem() methods
  on SSHServerProcess class. This information was made available as
  "env", "command", and "subsystem" properties of SSHServerProcess in
  AsyncSSH 1.11.0.

* Removed optional loop argument from all public AsyncSSH APIs,
  consistent with the deprecation of this argument in the asyncio
  package in Python 3.8. Calls will now always use the event loop
  which is active at the time of the call.

* Removed support for non-async context managers on AsyncSSH connections
  and processes and SFTP client connections and file objects. Callers
  should use "async with" to invoke the async context managers on
  these objects.

* Added support for SSHAgentClient being an async context manager. To
  be consistent with other connect calls, connect_agent() will now
  raise an exception when no agent is found or a connection failure
  occurs, rather than logging a warning and returning None. Callers
  should catch OSError or ChannelOpenError exceptions rather than
  looking for a return value of None when calling this function.

* Added set_input() and clear_input() methods on SSHLineEditorChannel
  to change the value of the current input line when line editing is
  enabled.

* Added is_closing() method to the SSHChannel, SSHProcess, SSHWriter,
  and SSHSubprocessTransport classes, mirroring the asyncio
  BaseTransport and StreamWriter methods added in Python 3.7.

* Added wait_closed() async method to the SSHWriter class, mirroring
  the asyncio StreamWriter method added in Python 3.7.

Release 1.18.0 (23 Aug 2019)
----------------------------

* Added support for GSSAPI ECDH and Edwards DH key exchange algorithms.

* Fixed gssapi-with-mic authentication to work with GSS key exchanges,
  in cases where gssapi-keyex is not supported.

* Made connect_ssh and connect_reverse_ssh methods into async context
  managers, simplifying the syntax needed to use them to create tunneled
  SSH connections.

* Fixed a couple of issues with known hosts matching on tunneled SSH
  connections.

* Improved flexibility of key/certificate parser automatic format
  detection to properly recognize PEM even when other arbitrary text
  is present at the beginning of the file. With this change, the
  parser can also now handle mixing of multiple key formats in a
  single file.

* Added support for OpenSSL "TRUSTED" PEM certificates. For now, no
  enforcement is done of the additional trust restrictions, but such
  certificates can be loaded and used by AsyncSSH without converting
  them back to regular PEM format.

* Fixed some additional SFTP and SCP issues related to parsing of
  Windows paths with drive letters and paths with multiple colons.

* Made AsyncSSH tolerant of a client which sends multiple service
  requests for the "ssh-userauth" service. This is needed by the
  Paramiko client when it tries more than one form of authentication
  on a connection.

Release 1.17.1 (23 Jul 2019)
----------------------------

* Improved construction of file paths in SFTP to better handle native
  Windows source paths containing backslashes or drive letters.

* Improved SFTP parallel I/O for large reads and file copies to better
  handle the case where a read returns less data than what was requested
  when not at the end of the file, allowing AsyncSSH to get back the
  right result even if the requested block size is larger than the
  SFTP server can handle.

* Fixed an issue where the requested SFTP block_size wasn't used in the
  get, copy, mget, and mcopy functions if it was larger than the
  default size of 16 KB.

* Fixed a problem where the list of client keys provided in an
  SSHClientConnectionOptions object wasn't always preserved properly
  across the opening of multiple SSH connections.

* Changed SSH agent client code to avoid printing a warning on Windows
  when unable to connect to the SSH agent using the default path. A
  warning will be printed if the agent_path or SSH_AUTH_SOCK is
  explicitly set, but AsyncSSH will remain quiet if no agent path is
  set and no SSH agent is running.

* Made AsyncSSH tolerant of unexpected authentication success/failure
  messages sent after authentication completes. AsyncSSH previously
  treated this as a protocol error and dropped the connection, while
  most other SSH implementations ignored these messages and allowed
  the connection to continue.

* Made AsyncSSH tolerant of SFTP status responses which are missing
  error message and language tag fields, improving interoperability
  with servers that omit these fields. When missing, AsyncSSH treats
  these fields as if they were set to empty strings.

Release 1.17.0 (31 May 2019)
----------------------------

* Added support for "reverse direction" SSH connections, useful to
  support applications like NETCONF Call Home, described in RFC 8071.

* Added support for the PyCA implementation of Chacha20-Poly1305,
  eliminating the dependency on libnacl/libsodium to provide this
  functionality, as long as OpenSSL 1.1.1b or later is installed.

* Restored libnacl support for Curve25519/Ed25519 on systems which
  have an older version of OpenSSL that doesn't have that support.
  This fallback also applies to Chacha20-Poly1305.

* Fixed Pageant support on Windows to use the Pageant agent by default
  when it is available and client keys are not explicitly configured.

* Disabled the use of RSA SHA-2 signatures when using the Pageant
  or Windows 10 OpenSSH agent on Windows, since neither of those
  support the signature flags options to request them.

* Fixed a regression where a callable was no longer usable in the
  sftp_factory argument of create_server.

Release 1.16.1 (30 Mar 2019)
----------------------------

* Added channel, connection, and env properties to SFTPServer instances,
  so connection and channel information can be used to influence the
  SFTP server's behavior. Previously, connection information was made
  available through the constructor, but channel and environment
  information was not. Now, all of these are available as properties
  on the SFTPServer instance without the need to explicitly store anything
  in a custom constructor.

* Optimized SFTP glob matching when the glob pattern contains directory
  names without glob characters in them. Thanks go to Mikhail Terekhov
  for contributing this improvement!

* Added support for PurePath in a few places that were missed when this
  support was originally added. Once again, thanks go to Mikhail Terekhov
  for these fixes.

* Fixed bug in SFTP parallel I/O file reader where it sometimes returned
  EOF prematurely. Thanks go to David G for reporting this problem and
  providing a reproducible test case.

* Fixed test failures seen on Fedora Rawhide. Thanks go to Georg Sauthoff
  for reporting this issue and providing a test environment to help debug
  it.

* Updated Ed25519/448 and Curve25519/448 tests to only run when these
  algorithms are available. Thanks go to Ondřej Súkup for reporting
  this issue and providing a suggested fix.

Release 1.16.0 (2 Mar 2019)
---------------------------

* Added support for Ed448 host/client keys and certificates and
  rewrote Ed25519 support to use the PyCA implementation, reducing
  the dependency on libnacl and libsodium to only be needed to
  support the chacha20-poly1305 cipher.

* Added support for PKCS#8 format Ed25519 and Ed448 private and
  public keys (in addition to the OpenSSH format previously
  supported).

* Added support for multiple delimiters in SSHReader's readuntil()
  function, causing it to return data as soon as any of the
  specified delimiters are matched.

* Added the ability to register custom key handlers in the line
  editor which can modify the input line, extending the built-in
  editing functionality.

* Added SSHSubprocessProtocol and SSHSubprocessTransport classes
  to provide compatibility with asyncio.SubprocessProtocol and
  asyncio.SubprocessTransport. Code which is designed to call
  BaseEventLoop.subprocess_shell() or BaseEventLoop.subprocess_exec()
  can be easily adapted to work against a remote process by calling
  SSHClientConnection.create_subprocess().

* Added support for sending keepalive messages when the SSH
  connection is idle, with an option to automatically disconnect
  the connection if the remote system doesn't respond to these
  keepalives.

* Changed AsyncSSH to ignore errors when loading unsupported key
  types from the default file locations.

* Changed the reuse_port option to only be available on Python
  releases which support it (3.4.4 and later).

* Fixed an issue where MSG_IGNORE packets could sometimes be sent
  between MSG_NEWKEYS and MSG_EXT_INFO, which caused some SSH
  implementations to fail to properly parse the MSG_EXT_INFO.

* Fixed a couple of errors in the handling of disconnects occurring
  prior to authentication completing.

* Renamed "session_encoding" and "session_errors" arguments in
  asyncssh.create_server() to "encoding" and "errors", to match
  the names used for these arguments in other AsyncSSH APIs. The
  old names are still supported for now, but they are marked as
  deprecated and will be removed in a future release.

Release 1.15.1 (21 Jan 2019)
----------------------------

* Added callback-based host validation in SSHClient, allowing callers
  to decide programmatically whether to trust server host keys and
  certificates rather than having to provide a list of trusted values
  in advance.

* Changed SSH client code to only load the default known hosts file if
  it exists. Previously an error was returned if a known_hosts value
  wasn't specified and the default known_hosts file didn't exist. For
  host validation to work in this case, verification callbacks must be
  implemented or other forms of validation such as X.509 trusted CAs
  or GSS-based key exchange must be used.

* Fixed known hosts validation to completely disable certificate checks
  when known_hosts is set to None. Previously, key checking was disabled
  in this case but other checks for certificate expiration and hostname
  mismatch were still performed, causing connections to fail even when
  checking was supposed to be disabled.

* Switched curve25519 key exchange to use the PyCA implementation,
  avoiding a dependency on libnacl/libsodium. For now, support for
  Ed25519 keys still requires these libraries.

* Added get_fingerprint() method to return a fingerprint of an SSHKey.


Release 1.15.0 (26 Nov 2018)
----------------------------

* Added the ability to pass keyword arguments provided in the scp()
  command through to asyncssh.connect() calls it makes, allowing
  things like custom credentials to be specified.

* Added support for a reuse_port argument in create_server(). If
  set, this will be passed to the asyncio loop.create_server() call
  which creates listening sockets.

* Added support for "soft" EOF when line editing is enabled so that
  EOF can be signalled multiple times on a channel. When Ctrl-D is
  received on a channel with line editing enabled, EOF is returned
  to the application but the channel remains open and capable of
  accepting more input, allowing an interactive shell to process
  the EOF for one command but still accept input for subsequent
  commands.

* Added support for the Windows 10 OpenSSH ssh-agent. Thanks go to
  SamP20 for providing an initial proof of concept and a suggested
  implementation.

* Reworked scoped link-local IPv6 address normalization to work
  better on Linux systems.

* Fixed a problem preserving directory structure in recursive scp().

* Fixed SFTP chmod tests to avoid attempting to set the sticky bit on
  a plain file, as this caused test failures on FreeBSD.

* Updated note in SSHClientChannel's send_signal() documentation to
  reflect that OpenSSH 7.9 and later should now support processing
  of signal messages.

Release 1.14.0 (8 Sep 2018)
---------------------------

* Changed license from EPL 1.0 to EPL 2.0 with GPL 2.0 or later as an
  available secondary license.

* Added support for automatically parallelizing large reads and writes
  made using the SFTPClientFile class, similar to what was already
  available in the get/put/copy methods of SFTPClient.

* Added support for get_extra_info() in SSH process classes, returning
  information associated with the channel the process is tied to.

* Added new set_extra_info() method on SSH connection and channel
  classes, allowing applications to store additional information on
  these objects.

* Added handlers for OpenSSH keepalive global & channel requests to
  avoid messages about unknown requests in the debug log. These requests
  are still logged, but at debug level 2 instead of 1 and they are not
  labeled as unknown.

* Fixed race condition when closing sockets associated with forwarded
  connections.

* Improved error handling during connection close in SFTPClient.

* Worked around issues with integer overflow on systems with a
  32-bit time_t value when dates beyond 2038 are used in X.509
  certificates.

* Added guards around some imports and tests which were causing
  problems on Fedora 27.

* Changed debug level for reporting PTY modes from 1 to 2 to reduce
  noise in the logs.

* Improved SFTP debug log output when sending EOF responses.

Release 1.13.3 (23 Jul 2018)
----------------------------

* Added support for setting the Unicode error handling strategy in
  conjunction with setting an encoding when creating new SSH sessions,
  streams, and processes. This strategy can also be set when specifying
  a session encoding in create_server(), and when providing an encoding
  in the get_comment() and set_comment() functions on private/public
  keys and certificates.

* Changed handling of Unicode in channels to use incremental codec,
  similar to what was previously done in process redirection.

* Added Python 3.7 to the list of classifiers in setup.py, now that it
  has been released.

* Updated Travis CI configuration to add Python 3.7 builds, and moved
  Linux builds on newer versions of Python up to xenial.

* Added missing coroutine decorator in test_channel.

Release 1.13.2 (3 Jul 2018)
---------------------------

* Added support for accessing client host keys via the OpenSSH
  ssh-keysign program when doing host-based authentication. If
  ssh-keysign is present and enabled on the system, an AsyncSSH
  based SSH client can use host-based authentication without
  access to the host private keys.

* Added support for using pathlib path objects when reading and
  writing private and public keys and certificates.

* Added support for auth_completed() callback in the SSHServer
  class which runs when authentication completes successfully
  on each new connection.

* Fixed host-based authentication unit tests to mock out calls
  to getnameinfo() to avoid failures on systems with restricted
  network functionality.

Release 1.13.1 (16 Jun 2018)
----------------------------

* Added client and server support for host-based SSH authentication.
  If enabled, this will allow all users from a given host to be
  authenticated by a shared host key, rather than each user needing
  their own key. This should only be used with hosts which are trusted
  to keep their host keys secure and provide accurate client usernames.

* Added support for RSA key exchange algorithms (rsa2048-sha256 and
  rsa1024-sha1) available in PuTTY and some mobile SSH clients.

* Added support for the SECP256K1 elliptic curve for ECDSA keys and
  ECDH key exchange. This curve is supported by the Bitvise SSH client
  and server.

* Added debug logging of the algorithms listed in a received kexinit
  message.

Release 1.13.0 (20 May 2018)
----------------------------

* Added support for dynamic port forwarding via SOCKS, where AsyncSSH
  will open a listener which understands SOCKS connect requests and
  for each request open a TCP/IP tunnel over SSH to the requested host
  and port.

* Added support in SSHProcess for I/O redirection to file objects that
  implement read(), write(), and close() functions as coroutines, such
  as the "aiofiles" package. In such cases, AsyncSSH will automatically
  detect that it needs to make async calls to these methods when it
  performs I/O.

* Added support for using pathlib objects in SSHProcess I/O redirection.

* Added multiple improvements to pattern matching support in the SFTPClient
  glob(), mget(), mput(), and mcopy() methods. AsyncSSH now allows you
  to use '**' in a pattern to do a recursive directory search, allows
  character ranges in square brackets in a pattern, and allows a trailing
  slash in a pattern to be specified to request that only directories
  matching the pattern should be returned.

* Fixed an issue with calling readline() and readuntil() with a timeout,
  where partial data received before the timeout was sometimes discarded.
  Any partial data which was received when a timeout occurs will now be
  left in the input buffer, so it is still available to future read()
  calls.

* Fixed a race condition where trying to restart a read() after a timeout
  could sometimes raise an exception about multiple simultaneous reads.

* Changed readuntil() in SSHReader to raise IncompleteReadError if the
  receive window fills up before a delimiter match is found. This also
  applies to readline(), which will return a partial line without a
  newline at the end when this occurs. To support longer lines, a caller
  can call readuntil() or readline() as many times as they'd like,
  appending the data returned to the previous partial data until a
  delimiter is found or some maximum size is exceeded. Since the default
  window size is 2 MBytes, though, it's very unlikely this will be needed
  in most applications.

* Reworked the crypto support in AsyncSSH to separate packet encryption
  and decryption into its own module and simplified the directory
  structure of the asyncssh.crypto package, eliminating a pyca subdirectory
  that was created back when AsyncSSH used a mix of PyCA and PyCrypto.


Release 1.12.2 (17 Apr 2018)
----------------------------

* Added support for using pathlib objects as paths in calls to SFTP
  methods, in addition to Unicode and byte strings. This is mainly
  intended for use in constructing local paths, but it can also be
  used for remote paths as long as POSIX-style pathlib objects are
  used and an appropriate path encoding is set to handle the
  conversion from Unicode to bytes.

* Changed server EXT_INFO message to only be sent after the first SSH key
  exchange, to match the specification recently published in RFC 8308.

* Fixed edge case in TCP connection forwarding where data received
  on a forward TCP connection was not delivered if the connection was
  closed or half-closed before the corresponding SSH tunnel was fully
  established.

* Made note about OpenSSH not properly handling send_signal more visible.

Release 1.12.1 (10 Mar 2018)
----------------------------

* Implemented a fix for CVE-2018-7749, where a modified SSH client could
  request that an AsyncSSH server perform operations before authentication
  had completed. Thanks go to Matthijs Kooijman for discovering and
  reporting this issue and helping to review the fix.

* Added a non-blocking collect_output() method to SSHClientProcess to
  allow applications to retrieve data received on an output stream
  without blocking. This call can be called multiple times and freely
  intermixed with regular read calls with a guarantee that output will
  always be returned in order and without duplication.

* Updated debug logging implementation to make it more maintainable, and
  to fix an issue where unprocessed packets were not logged in some cases.

* Extended the support below for non-ASCII characters in comments to apply
  to X.509 certificates, allowing an optional encoding to be passed in to
  get_comment() and set_comment() and a get_comment_bytes() function to
  get the raw comment bytes without performing Unicode decoding.

* Fixed an issue where a UnicodeDecodeError could be reported in some
  cases instead of a KeyEncryptionError when a private key was imported
  using the wrong passphrase.

* Fixed the reporting of the MAC algorithm selected during key exchange to
  properly report the cipher name for GCM and Chacha ciphers that don't
  use a separate MAC algorithm. The correct value was being returned in
  queries after the key exchange was complete, but the logging was being
  done before this adjustment was made.

* Fixed the documentation of connection_made() in SSHSession subclasses
  to properly reflect the type of SSHChannel objects passed to them.

Release 1.12.0 (5 Feb 2018)
---------------------------

* Enhanced AsyncSSH logging framework to provide detailed logging of
  events in the connection, channel, key exchange, authentication,
  sftp, and scp modules. Both high-level information logs and more
  detailed debug logs are available, and debug logging supports
  multiple debug levels with different amounts of verboseness.
  Logger objects are also available on various AsyncSSH classes to
  allow applications to report their own log events in a manner that
  can be tied back to a specific SSH connection or channel.

* Added support for begin_auth() to be a coroutine, so asynchronous
  operations can be performed within it to load state needed to
  perform SSH authentication.

* Adjusted key usage flags set on generated X.509 certificates to be more
  RFC compliant and work around an issue with OpenSSL validation of
  self-signed non-CA certificates.

* Updated key and certificate comment handling to be less sensitive to
  the encoding of non-ASCII characters. The get_comment() and set_comment()
  functions now take an optional encoding parameter, defaulting to UTF-8
  but allowing for other encodings. There's also a get_comment_bytes()
  function to get the comment data as bytes without performing Unicode
  decoding.

* Updated AsyncSSH to be compatible with beta release of Python 3.7.

* Updated code to address warnings reported by the latest version of pylint.

* Cleaned up various formatting issues in Sphinx documentation.

* Significantly reduced time it takes to run unit tests by decreasing
  the rounds of bcrypt encryption used when unit testing encrypted
  OpenSSH private keys.

* Added support for testing against uvloop in Travis CI.

Release 1.11.1 (15 Nov 2017)
----------------------------

* Switched to using PBKDF2 implementation provided by PyCA, replacing a
  much slower pure-Python implementation used in earlier releases.

* Improved support for file-like objects in process I/O redirection,
  properly handling objects which don't support fileno() and allowing
  both text and binary file objects based on whether they have an
  'encoding' member.

* Changed PEM parser to be forgiving of trailing blank lines.

* Updated documentation to note lack of support in OpenSSH for send_signal(),
  terminate(), and kill() channel requests.

* Updated unit tests to work better with OpenSSH 7.6.

* Updated Travis CI config to test with more recent Python versions.

Release 1.11.0 (9 Sep 2017)
---------------------------

* Added support for X.509 certificate based client and server authentication,
  as defined in RFC 6187.

  * DSA, RSA, and ECDSA keys are supported.
  * New methods are available on SSHKey private keys to generate X.509
    user, host, and CA certificates.
  * Authorized key and known host support has been enhanced to support
    matching on X.509 certificates and X.509 subject names.
  * New arguments have been added to create_connection() and create_server()
    to specify X.509 trusted root CAs, X.509 trusted root CA hash directories,
    and allowed X.509 certificate purposes.
  * A new load_certificates() function has been added to more easily pre-load
    a list of certificates from byte strings or files.
  * Support for including and validating OCSP responses is not yet available,
    but may be added in a future release.
  * This support adds a new optional dependency on pyOpenSSL in setup.py.

* Added command, subsystem, and environment properties to SSHProcess,
  SSHCompletedProcess, and ProcessError classes, as well as stdout and
  stderr properties in ProcessError which mirror what is already present
  in SSHCompletedProcess. Thanks go to iforapsy for suggesting this.

* Worked around a datetime.max bug on Windows.

* Increased the build timeout on TravisCI to avoid build failures.

Release 1.10.1 (19 May 2017)
----------------------------

* Fixed SCP to properly call exit() on SFTPServer when the copy completes.
  Thanks go to Arthur Darcet for discovering this and providing a
  suggested fix.

* Added support for passphrase to be specified when loading default client
  keys, and to ignore encrypted default keys if no passphrase is specified.

* Added additional known hosts test cases. Thanks go to Rafael Viotti
  for providing these.

* Increased the default number of rounds for OpenSSH-compatible bcrypt
  private key encryption to avoid a warning in the latest version of the
  bcrypt module, and added a note that the encryption strength scales
  linearly with the rounds value, not logarithmically.

* Fixed SCP unit test errors on Windows.

* Fixed some issues with Travis and Appveyor CI builds.

Release 1.10.0 (5 May 2017)
---------------------------

* Added SCP client and server support. The new asyncssh.scp() function
  can get and put files on a remote SCP server and copy files between
  two or more remote SCP servers, with options similar to what was
  previously supported for SFTP. On the server side, an SFTPServer used
  to serve files over SFTP can also serve files over SCP by simply
  setting allow_scp to True in the call to create_server().

* Added a new SSHServerProcess class which supports I/O redirection on
  inbound connections to an SSH server, mirroring the SSHClientProcess
  class added previously for outbound SSH client connections.

* Enabled TCP keepalive on SSH client and server connections.

* Enabled Python 3 highlighting in Sphinx documentation.

* Fixed a bug where a previously loaded SSHKnownHosts object wasn't
  properly accepted as a known_hosts value in create_connection() and
  enhanced known_hosts to accept a callable to allow applications to
  provide their own function to return trusted host keys.

* Fixed a bug where an exception was raised if the connection closed
  while waiting for an asynchronous authentication callback to complete.

* Fixed a bug where empty passwords weren't being properly supported.

Release 1.9.0 (18 Feb 2017)
---------------------------

* Added support for GSSAPI key exchange and authentication when the
  "gssapi" module is installed on UNIX or the "sspi" module from pypiwin32
  is installed on Windows.

* Added support for additional Diffie Hellman groups, and added the ability
  for Diffie Hellman and GSS group exchange to select larger group sizes.

* Added overridable methods format_user() and format_group() to format user
  and group names in the SFTP server, defaulting to the previous behavior of
  using pwd.getpwuid() and grp.getgrgid() on platforms that support those.

* Added an optional progress reporting callback on SFTP file transfers,
  and made the block size for these transfers configurable.

* Added append_private_key(), append_public_key(), and append_certificate()
  methods on the corresponding key and certificate classes to simplify
  the creating of files containing a list of keys/certificates.

* Updated readdir to break responses into chunks to avoid hitting maximum
  message size limits on large directories.

* Updated SFTP to work better on Windows, properly handling drive letters
  and conversion between forward and back slashes in paths and handling
  setting of attributes on open files and proper support for POSIX rename.
  Also, file closes now block until the close completes, to avoid issues
  with file locking.

* Updated the unit tests to run on Windows, and enabled continuous
  integration builds for Windows to automatically run on Appveyor.

Release 1.8.1 (29 Dec 2016)
---------------------------

* Fix an issue in attempting to load the 'nettle' library on Windows.

Release 1.8.0 (29 Dec 2016)
---------------------------

* Added support for forwarding X11 connections. When requested, AsyncSSH
  clients will allow remote X11 applications to tunnel data back to a local
  X server and AsyncSSH servers can request an X11 DISPLAY value to export
  to X11 applications they launch which will tunnel data back to an X
  server associated with the client.

* Improved ssh-agent forwarding support on UNIX to allow AsyncSSH
  servers to request an SSH_AUTH_SOCK value to export to applications
  they launch in order to access the client's ssh-agent. Previously,
  there was support for agent forwarding on server connections within
  AsyncSSH itself, but they did not provide this forwarding to other
  applications.

* Added support for PuTTY's Pageant agent on Windows systems, providing
  functionality similar to the OpenSSH agent on UNIX. AsyncSSH client
  connections from Windows can now access keys stored in the Pageant
  agent when they perform public key authentication.

* Added support for the umac-64 and umac-128 MAC algorithms, compatible
  with the implementation in OpenSSH. These algorithms are preferred
  over the HMAC algorithms when both are available and the cipher chosen
  doesn't already include a MAC.

* Added curve25519-sha256 as a supported key exchange algorithm. This
  algorithm is identical to the previously supported algorithm named
  'curve25519-sha256\@libssh.org', matching what was done in OpenSSH 7.3.
  Either name may now be used to request this type of key exchange.

* Changed the default order of key exchange algorithms to prefer the
  curve25519-sha256 algorithm over the ecdh-sha2-nistp algorithms.

* Added support for a readuntil() function in SSHReader, modeled after
  the readuntil() function in asyncio.StreamReader added in Python 3.5.2.
  Thanks go to wwjiang for suggesting this and providing an example
  implementation.

* Fixed issues where the explicitly provided event loop value was not
  being passed through to all of the places which needed it. Thanks go
  to Vladimir Rutsky for pointing out this problem and providing some
  initial fixes.

* Improved error handling when port forwarding is requested for a port
  number outside of the range 0-65535.

* Disabled use of IPv6 in unit tests when opening local loopback sockets
  to avoid issues with incomplete IPv6 support in TravisCI.

* Changed the unit tests to always start with a known set of environment
  variables rather than inheriting the environment from the shell
  running the tests. This was leading to test breakage in some cases.

Release 1.7.3 (22 Nov 2016)
---------------------------

* Updated unit tests to run properly in environments where OpenSSH
  and OpenSSL are not installed.

* Updated a process unit test to not depend on the system's default
  file encoding being UTF-8.

* Updated Mac TravisCI builds to use Xcode 8.1.

* Cleaned up some wording in the documentation.

Release 1.7.2 (28 Oct 2016)
---------------------------

* Fixed an issue with preserving file access times in SFTP, and updated
  the unit tests to more accurately detect this kind of failure.

* Fixed some markup errors in the documentation.

* Fixed a small error in the change log for release 1.7.0 regarding
  the newly added Diffie Hellman key exchange algorithms.

Release 1.7.1 (7 Oct 2016)
--------------------------

* Fix an error that prevented the docs from building.


Release 1.7.0 (7 Oct 2016)
--------------------------

* Added support for group 14, 16, and 18 Diffie Hellman key exchange
  algorithms which use SHA-256 and SHA-512.

* Added support for using SHA-256 and SHA-512 based signature algorithms
  for RSA keys and support for OpenSSH extension negotiation to advertise
  these signature algorithms.

* Added new load_keypairs and load_public_keys API functions which
  support explicitly loading keys using the same syntax that was
  previously available for specifying client_keys, authorized_client_keys,
  and server_host_keys arguments when creating SSH clients and servers.

* Enhanced the SSH agent client to support adding and removing keys
  and certificates (including support for constraints) and locking and
  unlocking the agent. Support has also been added for adding and
  removing smart card keys in the agent.

* Added support for getting and setting a comment value when generating
  keys and certificates, and decoding and encoding this comment when
  importing and exporting keys that support it. Currently, this is
  available for OpenSSH format private keys and OpenSSH and RFC 4716
  format public keys. These comment values are also passed on to the
  SSH agent when keys are added to it.

* Fixed a bug in the generation of ECDSA certificates that showed up
  when trying to use the nistp384 or nistp521 curves.

* Updated unit tests to use the new key and certificate generation
  functions, eliminating the dependency on the ssh-keygen program.

* Updated unit tests to use the new SSH agent support when adding keys
  to the SSH agent, eliminating the dependency on the ssh-add program.

* Incorporated a fix from Vincent Bernat for an issue with launching
  ssh-agent on some systems during unit testing.

* Fixed some typos in the documentation found by Jakub Wilk.

Release 1.6.2 (4 Sep 2016)
--------------------------

* Added generate_user_certificate() and generate_host_certificate() methods
  to SSHKey class to generate SSH certificates, and export_certificate()
  and write_certificate() methods on SSHCertificate class to export
  certificates for use in other tools.

* Improved editor unit tests to eliminate timing dependency.

* Cleaned up a few minor documentation issues.

Release 1.6.1 (27 Aug 2016)
---------------------------

* Added generate_private_key() function to create new DSA, RSA, ECDSA, or
  Ed25519 private keys which can be used as SSH user and host keys.

* Removed an unintended dependency in the SSHLineEditor on session objects
  keeping a private member which referenced the corresponding channel.

* Fixed a race condition in SFTP unit tests.

* Updated dependencies to require version 1.5 of the cryptography module
  and started to take advantage of the new one-shot sign and verify
  APIs it now supports.

* Clarified the documentation of the default return value of eof_received().

* Added new multi-user client and server examples, showing a single
  process opening multiple SSH connections in parallel.

* Updated development status and Python versions listed in setup.py.


Release 1.6.0 (13 Aug 2016)
---------------------------

* Added new create_process() and run() APIs modeled after the "subprocess"
  module to simplify redirection of stdin, stdout, and stderr and
  collection of output from remote SSH processes.

* Added input line editing and echoing capabilities to better support
  interactive SSH server applications. AsyncSSH server sessions will now
  automatically perform input echoing and provide basic line editing
  capabilities to clients which request a pseudo-terminal, avoiding the
  need for applications to provide this functionality.

* Added the ability to use SSHReader objects as async iterators in
  Python 3.5, returning input a line at a time.

* Added support for the IUTF8 terminal mode now recognized by OpenSSH 7.3.

* Fixed a bug where an SSHReader read() call could return an empty string
  when it followed a call to readline() instead of blocking until more
  input was available.

* Updated AsyncSSH to use the bcrypt package from PyCA, now that it
  has support for the kdf function.

* Updated the documentation and examples to show how to take advantage
  of the new features listed here.

Release 1.5.6 (18 Jun 2016)
---------------------------

* Added support for Python 3.5 asynchronous context managers in
  SSHConnection, SFTPClient, and SFTPFile, while still maintaining
  backward compatibility with older Python 3.4 syntax.

* Updated bcrypt check in test code to only test features that depend
  on it when the right version is available.

* Switched testing over to using tox to better support testing on
  multiple versions of Python.

* Added tests of new Python 3.5 async syntax.

* Expanded Travis CI coverage to test both Python 3.4 and 3.5 on MacOS.

* Updated documentation and examples to use Python 3.5 syntax.

Release 1.5.5 (11 Jun 2016)
---------------------------

* Updated public_key module to make sure the right version of bcrypt is
  installed before attempting to use it.

* Updated forward and sftp module unit tests to work better on Linux.

* Changed README links to point at new readthedocs.io domain.


Release 1.5.4 (6 Jun 2016)
--------------------------

* Added support for setting custom SSH client and server version strings.

* Added unit tests for the sftp module, bringing AsyncSSH up to 100%
  code coverage under test on all modules.

* Added new wait_closed() method in SFTPClient class to wait for an
  SFTP client session to be fully closed.

* Fixed an issue with error handling in new parallel SFTP file copy code.

* Fixed some other minor issues in SFTP found during unit tests.

* Fixed some minor documentation issues.

Release 1.5.3 (2 Apr 2016)
--------------------------

* Added support for opening tunneled SSH connections, where an SSH
  connection is opened over another SSH connection's direct TCP/IP
  channel.

* Improve performance of SFTP over high latency connections by having
  the internal copy method issue multiple read requests in parallel.

* Reworked SFTP to mark all coroutine functions explicitly, to provide
  better compatibility with the new Python 3.5 "await" syntax.

* Reworked create_connection() and create_server() functions to do
  argument checking immediately rather than in the SSHConnection
  constructors, improving error reporting and avoiding a bug in
  asyncio which can leak socket objects.

* Fixed a hang which could occur when attempting to close an SSH
  connection with a listener still active.

* Fixed an error related to passing keys in via public_key_auth_requested().

* Fixed a potential leak of an SSHAgentClient object when an error occurs
  while opening a client connection.

* Fixed some race conditions related to channel and connection closes.

* Fixed some minor documentation issues.

* Continued to expand unit test coverage, completing coverage of the
  connection module.

Release 1.5.2 (25 Feb 2016)
---------------------------

* Fixed a bug in UNIX domain socket forwarding introduced in 1.5.1 by the
  TCP_NODELAY change.

* Fixed channel code to report when a channel is closed with incomplete
  Unicode data in the receive buffer. This was previously reported
  correctly when EOF was received on a channel, but not when it was
  closed without sending EOF.

* Added unit tests for channel, forward, and stream modules, partial
  unit tests for the connection module, and a placeholder for unit
  tests for the sftp module.

Release 1.5.1 (23 Feb 2016)
---------------------------

* Added basic support for running AsyncSSH on Windows. Some functionality
  such as UNIX domain sockets will not work there, and the test suite will
  not run there yet, but basic functionality has been tested and seems
  to work. This includes features like bcrypt and support for newer
  ciphers provided by libnacl when these optional packages are installed.

* Greatly improved the performance of known_hosts matching on exact
  hostnames and addresses. Full wildcard pattern matching is still
  supported, but entries involving exact hostnames or addresses are
  now matched thousands of times faster.

* Split known_hosts parsing and matching into separate calls so that a
  known_hosts file can be parsed once and used to make connections to
  several different hosts. Thanks go to Josh Yudaken for suggesting
  this and providing a sample implementation.

* Updated AsyncSSH to allow SSH agent forwarding when it is requested
  even when local client keys are used to perform SSH authentication.

* Updated channel state machine to better handle close being received
  while the channel is paused for reading. Previously, some data would
  not be delivered in this case.

* Set TCP_NODELAY on sockets to avoid latency problems caused by TCP
  delayed ACK.

* Fixed a bug where exceptions were not always returned properly when
  attempting to drain writes on a stream.

* Fixed a bug which could leak a socket object after an error opening
  a local TCP listening socket.

* Fixed a number of race conditions uncovered during unit testing.

Release 1.5.0 (27 Jan 2016)
---------------------------

* Added support for OpenSSH-compatible direct and forwarded UNIX domain
  socket channels and local and remote UNIX domain socket forwarding.

* Added support for client and server side ssh-agent forwarding.

* Fixed the open_connection() method on SSHServerConnection to not include
  a handler_factory argument. This should only have been present on the
  start_server() method.

* Fixed wait_closed() on SSHForwardListener to work properly when a
  close is in progress at the time of the call.

Release 1.4.1 (23 Jan 2016)
---------------------------

* Fixed a bug in SFTP introduced in 1.4.0 related to handling of
  responses to non-blocking file closes.

* Updated code to avoid calling asyncio.async(), deprecated in
  Python 3.4.4.

* Updated unit tests to avoid errors on systems with an older version
  of OpenSSL installed.

Release 1.4.0 (17 Jan 2016)
---------------------------

* Added ssh-agent client support, automatically using it when SSH_AUTH_SOCK
  is set and client private keys aren't explicitly provided.

* Added new wait_closed() API on SSHConnection to allow applications to wait
  for a connection to be fully closed and updated examples to use it.

* Added a new login_timeout argument when creating an SSH server.

* Added a missing acknowledgement response when canceling port forwarding
  and fixed a few other issues related to cleaning up port forwarding
  listeners.

* Added handlers to improve the catching and reporting of exceptions that
  are raised in asynchronous tasks.

* Reworked channel state machine to perform clean up on a channel only
  after a close is both sent and received.

* Fixed SSHChannel to run the connection_lost() handler on the SSHSession
  before unblocking callers of wait_closed().

* Fixed wait_closed() on SSHListener to wait for the acknowledgement from
  the SSH server before returning.

* Fixed a race condition in port forwarding code.

* Fixed a bug related to sending a close on a channel which got a failure
  when being opened.

* Fixed a bug related to handling term_type being set without term_size.

* Fixed some issues related to the automatic conversion of client
  keyboard-interactive auth to password auth. With this change, automatic
  conversion will only occur if the application doesn't override the
  kbdint_challenge_received() method and it will only attempt to
  authenticate once with the password provided.

Release 1.3.2 (26 Nov 2015)
---------------------------

* Added server-side support for handling password changes during password
  authentication, and fixed a few other auth-related bugs.

* Added the ability to override the automatic support for keyboard-interactive
  authentication when password authentication is supported.

* Fixed a race condition in unblocking streams.

* Removed support for OpenSSH v00 certificates now that OpenSSH no longer
  supports them.

* Added unit tests for auth module.

Release 1.3.1 (6 Nov 2015)
--------------------------

* Updated AsyncSSH to depend on version 1.1 or later of PyCA and added
  support for using its new Elliptic Curve Diffie Hellman (ECDH)
  implementation, replacing the previous AsyncSSH native Python
  version.

* Added support for specifying a passphrase in the create_connection,
  create_server, connect, and listen functions to allow file names
  or byte strings containing encrypted client and server host keys
  to be specified in those calls.

* Fixed handling of cancellation in a few AsyncSSH calls, so it is
  now possible to make calls to things like stream read or drain which
  time out.

* Fixed a bug in keyboard-interactive fallback to password auth which
  was introduced when support was added for auth functions optionally
  being coroutines.

* Move bcrypt check in encrypted key handling until it is needed so
  better errors can be returned if a passphrase is not specified or the
  key derivation function used in a key is unknown.

* Added unit tests for the auth_keys module.

* Updated unit tests to better handle bcrypt or libnacl not being
  installed.

Release 1.3.0 (10 Oct 2015)
---------------------------

* Updated AsyncSSH dependencies to make PyCA version 1.0.0 or later
  mandatory and remove the older PyCrypto support. This change also
  adds support for the PyCA implementation of ECDSA and removes support
  for RC2-based private key encryption that was only supported by
  PyCrypto.

* Refactored ECDH and Curve25519 key exchange code so they can share an
  implementation, and prepared the code for adding a PyCA shim for this
  as soon as support for that is released.

* Hardened the DSA and RSA implementations to do stricter checking of the
  key exchange response, and sped up the RSA implementation by taking
  advantage of optional RSA private key parameters when they are present.

* Added support for asynchronous client and server authentication,
  allowing auth-related callbacks in SSHClient and SSHServer to optionally
  be defined as coroutines.

* Added support for asynchronous SFTP server processing, allowing callbacks
  in SFTPServer to optionally be defined as coroutines.

* Added support for a broader set of open mode flags in the SFTP server.
  Note that this change is not completely backward compatible with previous
  releases. If you have application code which expects a Python mode
  string as an argument to SFTPServer open method, it will need to be
  changed to expect a pflags value instead.

* Fixed handling of eof_received() when it returns false to close the
  half-open connection but still allow sending or receiving of exit status
  and exit signals.

* Added unit tests for the asn1, cipher, compression, ec, kex, known_hosts,
  mac, and saslprep modules and expanded the set of pbe and public_key
  unit tests.

* Fixed a set of issues uncovered by ASN.1 unit tests:

    * Removed extra 0xff byte when encoding integers of the form -128*256^n
    * Fixed decoding error for OIDs beginning with 2.n where n >= 40
    * Fixed range check for second component of ObjectIdentifier
    * Added check for extraneous 0x80 bytes in ObjectIdentifier components
    * Added check for negative component values in ObjectIdentifier
    * Added error handling for ObjectIdentifier components being non-integer
    * Added handling for missing length byte after extended tag
    * Raised ASN1EncodeError instead of TypeError on unsupported types

* Added validation on asn1_class argument, and equality and hash methods
  to BitString, RawDERObject, and TaggedDERObject. Also, reordered
  RawDERObject arguments to be consistent with TaggedDERObject and added
  str method to ObjectIdentifier.

* Fixed a set of issues uncovered by additional pbe unit tests:

    * Encoding and decoding of PBES2-encrypted keys with a PRF other than
      SHA1 is now handled correctly.
    * Some exception messages were made more specific.
    * Additional checks were put in for empty salt or zero iteration count
      in encryption parameters.

* Fixed a set of issues uncovered by additional public key unit tests:

    * Properly handle PKCS#8 keys with invalid ASN.1 data
    * Properly handle PKCS#8 DSA & RSA keys with non-sequence for arg_params
    * Properly handle attempts to import empty string as a public key
    * Properly handle encrypted PEM keys with missing DEK-Info header
    * Report check byte mismatches for encrypted OpenSSH keys as bad passphrase
    * Return KeyImportError instead of KeyEncryptionError when passphrase
      is needed but not provided

* Added information about branches to CONTRIBUTING guide.

* Performed a bunch of code cleanup suggested by pylint.

Release 1.2.1 (26 Aug 2015)
---------------------------

* Fixed a problem with passing in client_keys=None to disable public
  key authentication in the SSH client.

* Updated Unicode handling to allow multi-byte Unicode characters to be
  split across successive SSH data messages.

* Added a note to the documentation for AsyncSSH create_connection()
  explaining how to perform the equivalent of a connect with a timeout.

Release 1.2.0 (6 Jun 2015)
--------------------------

* Fixed a problem with the SSHConnection context manager on Python versions
  older than 3.4.2.

* Updated the documentation for get_extra_info() in the SSHConnection,
  SSHChannel, SSHReader, and SSHWriter classes to contain pointers
  to get_extra_info() in their parent transports to make it easier to
  see all of the attributes which can be queried.

* Clarified the legal return values for the session_requested(),
  connection_requested(), and server_requested() methods in
  SSHServer.

* Eliminated calls to the deprecated importlib.find_loader() method.

* Made improvements to README suggested by Nicholas Chammas.

* Fixed a number of issues identified by pylint.

Release 1.1.1 (25 May 2015)
---------------------------

* Added new start_sftp_server method on SSHChannel to allow applications
  using the non-streams API to start an SFTP server.

* Enhanced the default format_longname() method in SFTPServer to properly
  handle the case where not all of the file attributes are returned by
  stat().

* Fixed a bug related to the new allow_pty parameter in create_server.

* Fixed a bug in the hashed known_hosts support introduced in some recent
  refactoring of the host pattern matching code.

Release 1.1.0 (22 May 2015)
---------------------------

* SFTP is now supported!

  * Both client and server support is available.
  * SFTP version 3 is supported, with OpenSSH extensions.
  * Recursive transfers and glob matching are supported in the client.
  * File I/O APIs allow files to be accessed without downloading them.

* New simplified connect and listen APIs have been added.

* SSHConnection can now be used as a context manager.

* New arguments to create_server now allow the specification of a
  session_factory and encoding or sftp_factory as well as controls
  over whether a pty is allowed and the window and max packet size,
  avoiding the need to create custom SSHServer subclasses or custom
  SSHServerChannel instances.

* New examples have been added for SFTP and to show the use of the new
  connect and listen APIs.

* Copyrights in changed files have all been updated to 2015.

Release 1.0.1 (13 Apr 2015)
---------------------------

* Fixed a bug in OpenSSH private key encryption introduced in some
  recent cipher refactoring.

* Added bcrypt and libnacl as optional dependencies in setup.py.

* Changed test_keys test to work properly when bcrypt or libnacl aren't
  installed.

Release 1.0.0 (11 Apr 2015)
---------------------------

* This release finishes adding a number of major features, finally making
  it worthy of being called a "1.0" release.

* Host and user certificates are now supported!

  * Enforcement is done on principals in certificates.
  * Enforcement is done on force-command and source-address critical options.
  * Enforcement is done on permit-pty and permit-port-forwarding extensions.

* OpenSSH-style known hosts files are now supported!

  * Positive and negative wildcard and CIDR-style patterns are supported.
  * HMAC-SHA1 hashed host entries are supported.
  * The @cert-authority and @revoked markers are supported.

* OpenSSH-style authorized keys files are now supported!

  * Both client keys and certificate authorities are supported.
  * Enforcement is done on from and principals options during key matching.
  * Enforcement is done on no-pty, no-port-forwarding, and permitopen.
  * The command and environment options are supported.
  * Applications can query for their own non-standard options.

* Support has been added for OpenSSH format private keys.

  * DSA, RSA, and ECDSA keys in this format are now supported.
  * Ed25519 keys are supported when libnacl and libsodium are installed.
  * OpenSSH private key encryption is supported when bcrypt is installed.

* Curve25519 Diffie-Hellman key exchange is now available via either the
  curve25519-donna or libnacl and libsodium packages.

* ECDSA key support has been enhanced.

  * Support is now available for PKCS#8 ECDSA v2 keys.
  * Support is now available for both NamedCurve and explicit ECParameter
    versions of keys, as long as the parameters match one of the supported
    curves (nistp256, nistp384, or nistp521).

* Support is now available for the OpenSSH chacha20-poly1305 cipher when
  libnacl and libsodium are installed.

* Cipher names specified in private key encryption have been changed to be
  consistent with OpenSSH cipher naming, and all SSH ciphers can now be
  used for encryption of keys in OpenSSH private key format.

* A couple of race conditions in SSHChannel have been fixed and channel
  cleanup is now delayed to allow outstanding message handling to finish.

* Channel exceptions are now properly delivered in the streams API.

* A bug in SSHStream read() where it could sometimes return more data than
  requested has been fixed. Also, read() has been changed to properly block
  and return all data until EOF or a signal is received when it is called
  with no length.

* A bug in the default implementation of keyboard-interactive authentication
  has been fixed, and the matching of a password prompt has been loosened
  to allow it to be used for password authentication on more devices.

* Missing code to resume reading after a stream is paused has been added.

* Improvements have been made in the handling of canceled requests.

* The test code has been updated to test Ed25519 and OpenSSH format
  private keys.

* Examples have been updated to reflect some of the new capabilities.

Release 0.9.2 (26 Jan 2015)
---------------------------

* Fixed a bug in PyCrypto CipherFactory introduced during PyCA refactoring.

Release 0.9.1 (3 Dec 2014)
--------------------------

* Added some missing items in setup.py and MANIFEST.in.

* Fixed the install to work even when cryptographic dependencies aren't
  yet installed.

* Fixed an issue where get_extra_info calls could fail if called when
  a connection or session was shutting down.

Release 0.9.0 (14 Nov 2014)
---------------------------

* Added support to use PyCA (0.6.1 or later) for cryptography. AsyncSSH
  will automatically detect and use either PyCA, PyCrypto, or both depending
  on which is installed and which algorithms are requested.

* Added support for AES-GCM ciphers when PyCA is installed.

Release 0.8.4 (12 Sep 2014)
---------------------------

* Fixed an error in the encode/decode functions for PKCS#1 DSA public keys.

* Fixed a bug in the unit test code for import/export of RFC4716 public keys.

Release 0.8.3 (16 Aug 2014)
---------------------------

* Added a missing import in the curve25519 implementation.

Release 0.8.2 (16 Aug 2014)
---------------------------

* Provided a better long description for PyPI.

* Added link to PyPI in documentation sidebar.

Release 0.8.1 (15 Aug 2014)
---------------------------

* Added a note in the :meth:`validate_public_key()
  <SSHServer.validate_public_key>` documentation clarifying that AsyncSSH
  will verify that the client possesses the corresponding private key before
  authentication is allowed to succeed.

* Switched from setuptools to distutils and added an initial set of unit
  tests.

* Prepared the package to be uploaded to PyPI.

Release 0.8.0 (15 Jul 2014)
---------------------------

* Added support for Curve25519 Diffie Hellman key exchange on systems with
  the curve25519-donna Python package installed.

* Updated the examples to more clearly show what values are returned even
  when not all of the return values are used.

Release 0.7.0 (7 Jun 2014)
--------------------------

* This release adds support for the "high-level" ``asyncio`` streams API,
  in the form of the :class:`SSHReader` and :class:`SSHWriter` classes
  and wrapper methods such as :meth:`open_session()
  <SSHClientConnection.open_session>`, :meth:`open_connection()
  <SSHClientConnection.open_connection>`, and :meth:`start_server()
  <SSHClientConnection.start_server>`. It also allows the callback
  methods on :class:`SSHServer` to return either SSH session objects or
  handler functions that take :class:`SSHReader` and :class:`SSHWriter`
  objects as arguments. See :meth:`session_requested()
  <SSHServer.session_requested>`, :meth:`connection_requested()
  <SSHServer.connection_requested>`, and :meth:`server_requested()
  <SSHServer.server_requested>` for more information.

* Added new exceptions :exc:`BreakReceived`, :exc:`SignalReceived`, and
  :exc:`TerminalSizeChanged` to report when these messages are received
  while trying to read from an :class:`SSHServerChannel` using the new
  streams API.

* Changed :meth:`create_server() <SSHClientConnection.create_server>` to
  accept either a callable or a coroutine for its ``session_factory``
  argument, to allow asynchronous operations to be used when deciding
  whether to accept a forwarded TCP connection.

* Renamed ``accept_connection()`` to :meth:`create_connection()
  <SSHServerConnection.create_connection>` in the :class:`SSHServerConnection`
  class for consistency with :class:`SSHClientConnection`, and added a
  corresponding :meth:`open_connection() <SSHServerConnection.open_connection>`
  method as part of the streams API.

* Added :meth:`get_exit_status() <SSHClientChannel.get_exit_status>` and
  :meth:`get_exit_signal() <SSHClientChannel.get_exit_signal>` methods
  to the :class:`SSHClientChannel` class.

* Added :meth:`get_command() <SSHServerChannel.get_command>` and
  :meth:`get_subsystem() <SSHServerChannel.get_subsystem>` methods to
  the :class:`SSHServerChannel` class.

* Fixed the name of the :meth:`write_stderr() <SSHServerChannel.write_stderr>`
  method and added the missing :meth:`writelines_stderr()
  <SSHServerChannel.writelines_stderr>` method to the :class:`SSHServerChannel`
  class for outputting data to the stderr channel.

* Added support for a return value in the :meth:`eof_received()
  <SSHClientSession.eof_received>` of :class:`SSHClientSession`,
  :class:`SSHServerSession`, and :class:`SSHTCPSession` to support
  half-open channels. By default, the channel is automatically closed
  after :meth:`eof_received() <SSHClientSession.eof_received>` returns,
  but returning ``True`` will now keep the channel open, allowing output
  to still be sent on the half-open channel. This is done automatically
  when the new streams API is used.

* Added values ``'local_peername'`` and ``'remote_peername'`` to the set
  of information available from the :meth:`get_extra_info()
  <SSHTCPChannel.get_extra_info>` method in the :class:`SSHTCPChannel` class.

* Updated functions returning :exc:`IOError` or :exc:`socket.error` to
  return the new :exc:`OSError` exception introduced in Python 3.3.

* Cleaned up some errors in the documentation.

* The :ref:`API`, :ref:`ClientExamples`, and :ref:`ServerExamples` have
  all been updated to reflect these changes, and new examples showing the
  streams API have been added.

Release 0.6.0 (11 May 2014)
---------------------------

* This release is a major revamp of the code to migrate from the
  ``asyncore`` framework to the new ``asyncio`` framework in Python
  3.4. All the APIs have been adapted to fit the new ``asyncio``
  paradigm, using coroutines wherever possible to avoid the need
  for callbacks when performing asynchronous operations.

  So far, this release only supports the "low-level" ``asyncio`` API.

* The :ref:`API`, :ref:`ClientExamples`, and :ref:`ServerExamples` have
  all been updated to reflect these changes.


Release 0.5.0 (11 Oct 2013)
---------------------------

* Added the following new classes to support fully asynchronous
  connection forwarding, replacing the methods previously added in
  release 0.2.0:

  * :class:`!SSHClientListener`
  * :class:`!SSHServerListener`
  * :class:`!SSHClientLocalPortForwarder`
  * :class:`!SSHClientRemotePortForwarder`
  * :class:`!SSHServerPortForwarder`

  These new classes allow for DNS lookups and other operations to be
  performed fully asynchronously when new listeners are set up. As with
  the asynchronous connect changes below, methods are now available
  to report when the listener is opened or when an error occurs during
  the open rather than requiring the listener to be fully set up in a
  single call.

* Updated examples in :ref:`ClientExamples` and :ref:`ServerExamples`
  to reflect the above changes.

Release 0.4.0 (28 Sep 2013)
---------------------------

* Added support in :class:`!SSHTCPConnection` for the following methods
  to allow asynchronous operations to be used when accepting inbound
  connection requests:

  * :meth:`!handle_open_request`
  * :meth:`!report_open`
  * :meth:`!report_open_error`

  These new methods are used to implement asynchronous connect
  support for local and remote port forwarding, and to support
  trying multiple destination addresses when connection failures
  occur.

* Cleaned up a few minor documentation errors.

Release 0.3.0 (26 Sep 2013)
---------------------------

* Added support in :class:`SSHClient` and :class:`SSHServer` for setting
  the key exchange, encryption, MAC, and compression algorithms allowed
  in the SSH handshake.

* Refactored the algorithm selection code to pull a common matching
  function back into ``_SSHConnection`` and simplify other modules.

* Extended the listener class to open multiple listening sockets when
  necessary, fixing a bug where sockets opened to listen on ``localhost``
  were not properly accepting both IPv4 and IPv6 connections.

  Now, any listen request which resolves to multiple addresses will open
  listening sockets for each address.

* Fixed a bug related to tracking of listeners opened on dynamic ports.

Release 0.2.0 (21 Sep 2013)
---------------------------

* Added support in :class:`SSHClient` for the following methods related
  to performing standard SSH port forwarding:

  * :meth:`!forward_local_port`
  * :meth:`!cancel_local_port_forwarding`
  * :meth:`!forward_remote_port`
  * :meth:`!cancel_remote_port_forwarding`
  * :meth:`!handle_remote_port_forwarding`
  * :meth:`!handle_remote_port_forwarding_error`

* Added support in :class:`SSHServer` for new return values in
  :meth:`!handle_direct_connection`
  and :meth:`!handle_listen` to activate
  standard SSH server-side port forwarding.

* Added a client_addr argument and member variable to :class:`SSHServer`
  to hold the client's address information.

* Added and updated examples related to port forwarding and using
  :class:`!SSHTCPConnection` to open direct and forwarded TCP
  connections in :ref:`ClientExamples` and :ref:`ServerExamples`.

* Cleaned up some of the other documentation.

* Removed a debug print statement accidentally left in related to
  SSH rekeying.

Release 0.1.0 (14 Sep 2013)
---------------------------

* Initial release
