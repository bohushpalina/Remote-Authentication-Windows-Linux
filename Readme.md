 
# Remote-Authentication-Windows-Linux

Coursework repository exploring remote user authentication architectures, protocols, and system interfaces across **Linux** and **Windows**, accompanied by practical **C/C++** implementations and comparative analysis.

## Repository Structure

* `docs/` — Coursework report and assignment documentation.
* `presentation/` — Defense presentation slides (to be added).
* `src/linux/` — Linux PAM authentication demo (`pam_demo`) and sample `myauth` stack configurations (`pam_unix.so`, `pam_permit.so`, `pam_deny.so`).
* `src/windows/` — Windows SSPI client/server token-exchange demo (`sspi_client`, `sspi_server`) over TCP (`port 5556`) supporting `NTLM` and `Negotiate`.

## Overview of Practical Demos

1 **Linux PAM (`src/linux/`)**
   Uses `pam_start`, `pam_authenticate`, `pam_acct_mgmt`, and `pam_end` with a custom `conversation` callback and hidden terminal input (`termios`) to show how module order and control flags (`required`, `sufficient`) govern access policy without recompiling code.

2 **Windows SSPI (`src/windows/`)**
   Uses `AcquireCredentialsHandle`, `InitializeSecurityContext`, and `AcceptSecurityContext` over length-prefixed TCP messages to establish a security context and query the authenticated user and security package.

## Key Takeaways

* **Linux:** Modular and transparent policy control via PAM, paired with protocols and services such as SSH, Kerberos, NSS/SSSD, LDAP, and RADIUS.
* **Windows:** Centralized security via LSASS and unified SSPI token negotiation (`Kerberos`, `Negotiate`, `NTLM`), with `Kerberos` preferred in domain environments and `NTLM` retained mainly for compatibility.
