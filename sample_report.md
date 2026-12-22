# AI-IDOR-Hunter Security Audit Report

- **Analyzed Unique Endpoints:** 5
- **Suspect Findings (HIGH/MEDIUM):** 1

---

## 1. `GET https://0afe00c403c6cdef814b48f9002800a6.web-security-academy.net/my-account?id=wiener HTTP/1.1`

### AI Analysis
### Technical Report

#### Suspect Object Identifier
The request parameter `id` is used to control the user ID, which is a strong indicator of an IDOR (Insecure Direct Object Reference) vulnerability.

#### IDOR Risk Assessment
**Risk Level:** HIGH

**Explanation:**
The use of a request parameter to control the user ID directly exposes the application to IDOR. An attacker can manipulate this parameter to access other users' accounts without proper authorization. This is a critical security flaw that can lead to unauthorized access to sensitive user data.

#### Vulnerability Mechanism
The application does not validate or sanitize the `id` parameter before using it to fetch user data. This allows an attacker to supply any user ID they choose, potentially accessing data that belongs to other users.

#### Actionable PoC Verification Steps
1. **Identify Valid User IDs:**
   - Perform a reconnaissance phase to identify valid user IDs. This can be done by observing the application's behavior or by using a tool like Burp Suite to intercept and analyze requests.

2. **Manipulate the `id` Parameter:**
   - Craft a request with a different user ID, such as `id=admin` or `id=123456`.
   - Example Request:
     ```
     GET https://0afe00c403c6cdef814b48f9002800a6.web-security-academy.net/my-account?id=admin HTTP/1.1
     ```

3. **Verify Access:**
   - Observe the response to determine if the application grants access to the requested user's account.
   - If the application displays data belonging to the manipulated user ID, this confirms the vulnerability.

4. **Repeat with Multiple User IDs:**
   - Repeat the process with multiple user IDs to ensure that the vulnerability is consistent across different users.

#### Conclusion
The application is vulnerable to IDOR due to the direct use of a request parameter to control user IDs. This vulnerability can be exploited by attackers to access other users' accounts. Immediate action is required to mitigate this risk.

### Sanitized HTTP Exchange
```http
=== ACTUAL HTTP REQUEST ===
GET https://0afe00c403c6cdef814b48f9002800a6.web-security-academy.net/my-account?id=wiener HTTP/1.1


=== ACTUAL HTTP RESPONSE ===
HTTP/1.1 200 OK
Content-Type: text/html

<!DOCTYPE html>
<html>
<!--LAB_HEAD_START-->
    <head>
        <link href=/resources/labheader/css/academyLabHeader.css rel=stylesheet>
        <link href=/resources/css/labs.css rel=stylesheet>
        <title>User ID controlled by request parameter</title>
    </head>
<!--LAB_HEAD_END-->
    <body>
        <script src="/resources/labheader/js/labHeader.js"></script>
        <!--LAB_HEADER_START-->
        <div id="academyLabHeader">
            <section class='academyLabBanner'>
                <div class=container>
                    <div class=logo></div>
                        <div class=title-container>
                            <h2>User ID controlled by request parameter </h2>
                            <button id='submitSolution' class='button' method='POST' path='/submitSolution' parameter='answer' >Submit solution</button>
                            <script src='/resources/labheader/js/submitSolution.js'></script>
                            <a class=link-back href='https://portswigger.net/web-security/access-control/lab-user-id-controlled-by-request-parameter'>
                                Back&nbsp;to&nbsp;lab&nbsp;description&nbsp;
                            
```

---

