/*
Copyright 2025 Google LLC

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

#include "third_party/bofdef.h"
#include "third_party/beacon.h"
#include <memory.h>
#include "third_party/webservices.h"

WINBASEAPI LPVOID WINAPI KERNEL32$HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes);
WINBASEAPI HANDLE WINAPI KERNEL32$GetProcessHeap(VOID);
WINBASEAPI HMODULE WINAPI KERNEL32$LoadLibraryA(LPCSTR lpLibFileName);


// If the requested action needs more space an our current buff
// We should just double the size and copy over the existing data
void checkBuffSize(char **inBuff, char **currentPos, int *currSize, int *remaining, int neededSize){
    if (neededSize > (*remaining) - 1) {
        int offset = *currentPos - *inBuff;
        int newSize = *currSize;
        while (newSize - offset < neededSize) {
            newSize *= 2;
        }

        char* newBuff = (char*)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, newSize);
        if (!newBuff) {
            BeaconPrintf(CALLBACK_ERROR, "Failed to allocate new buffer");
            return;
        }

        memcpy(newBuff, *inBuff, offset);
        KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, *inBuff);

        *inBuff = newBuff;
        // Set current position in the same amount it was for the old buff
        *currentPos = *inBuff + offset;
        // Set the current size to be our new size
        *currSize = newSize;
        // Update the remaining size
        *remaining = newSize - offset;
    }
}

int mystrcmp(const char* s1, const char* s2, const ULONG length)
{
    for (ULONG i = 0; i < length; ++i) {
        // If characters are different
        if (s1[i] != s2[i]) {
            return 1;
        }
    }
    // JUST SO YOU KNOW, THIS WILL MATCH APPLE AND APPLEPIE
    return 0;
}


#include "search_enumerate.c"

#pragma GCC push_options
#pragma GCC optimize("O0")
void *memset(void *dst, int s, size_t count)
{
    size_t i = 0;
    char *dst2 = dst;
    for (i = 0; i < count; i++)
    {
        dst2[i] = s;
    }
    return dst;
}
#pragma GCC pop_options

#pragma GCC push_options
#pragma GCC optimize("O0")
void *memcpy(void *dest, const void *src, size_t n)
{
    char *d = (char *)dest;
    const char *s = (const char *)src;

    while (n--)
    {
        *d++ = *s++;
    }

    return dest;
}
#pragma GCC pop_options

char* bytesToSid(BYTE* sidBytes, ULONG sidLength) {
    if (!sidBytes || sidLength < 8) {
        return NULL;
    }

    BYTE revision = sidBytes[0];
    BYTE subAuthorityCount = sidBytes[1];

    if (sidLength < (8 + subAuthorityCount * sizeof(DWORD))) {
        return NULL;
    }

    unsigned long long identifierAuthority = 0;
    identifierAuthority = ((unsigned long long)sidBytes[2] << 40) |
                        ((unsigned long long)sidBytes[3] << 32) |
                        ((unsigned long long)sidBytes[4] << 24) |
                        ((unsigned long long)sidBytes[5] << 16) |
                        ((unsigned long long)sidBytes[6] << 8)  |
                        ((unsigned long long)sidBytes[7]);

    char* sidString = (char*)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 256);
    if (!sidString) {
        return NULL;
    }

    int offset;
    if (identifierAuthority <= 0xFFFFFFFF) {
        offset = MSVCRT$sprintf(sidString, "S-%u-%lu", revision, (unsigned long)identifierAuthority);
    } else {
        offset = MSVCRT$sprintf(sidString, "S-%u-%llu", revision, identifierAuthority);
    }

    for (int i = 0; i < subAuthorityCount; i++) {
        DWORD subAuthority;
        memcpy(&subAuthority, &sidBytes[8 + i * sizeof(DWORD)], sizeof(DWORD));
        offset += MSVCRT$sprintf(sidString + offset, "-%u", subAuthority);
    }
    return sidString;
}

void go(char *args, int length)
{
    // This is a big block of all the default LDAP attributes we pull
    // This could be moved to after args check to avoid unnecessary allocs
    wchar_t *attr1 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 31 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr1, L"addata:msds-groupmsamembership");
    wchar_t *attr2 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 25 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr2, L"addata:useraccountcontrol");
    wchar_t *attr3 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 17 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr3, L"addata:isdeleted");
    wchar_t *attr4 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 21 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr4, L"addata:samaccounttype");
    wchar_t *attr5 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 21 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr5, L"addata:samaccountname");
    wchar_t *attr6 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 19 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr6, L"addata:objectclass");
    wchar_t *attr7 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 12 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr7, L"addata:name");
    wchar_t *attr8 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 20 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr8, L"addata:schemaidguid");
    wchar_t *attr9 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 14 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr9, L"addata:gplink");
    wchar_t *attr10 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 17 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr10, L"addata:gpoptions");
    wchar_t *attr11 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 22 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr11, L"addata:trustdirection");
    wchar_t *attr12 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 23 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr12, L"addata:trustattributes");
    wchar_t *attr13 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 10 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr13, L"addata:cn");
    wchar_t *attr14 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 22 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr14, L"addata:gpcfilesyspath");
    wchar_t *attr15 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 19 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr15, L"addata:description");
    wchar_t *attr16 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 19 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr16, L"addata:whencreated");
    wchar_t *attr17 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 29 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr17, L"addata:msds-behavior-version");
    wchar_t *attr18 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 18 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr18, L"addata:admincount");
    wchar_t *attr19 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 33 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr19, L"addata:msds-allowedtodelegateto");
    wchar_t *attr20 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 17 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr20, L"addata:lastlogon");
    wchar_t *attr21 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 26 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr21, L"addata:lastlogontimestamp");
    wchar_t *attr22 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 18 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr22, L"addata:pwdlastset");
    wchar_t *attr23 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 28 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr23, L"addata:serviceprincipalname");
    wchar_t *attr24 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 19 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr24, L"addata:displayname");
    wchar_t *attr25 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 12 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr25, L"addata:mail");
    wchar_t *attr26 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 13 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr26, L"addata:title");
    wchar_t *attr27 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 21 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr27, L"addata:homedirectory");
    wchar_t *attr28 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 20 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr28, L"addata:userpassword");
    wchar_t *attr29 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 18 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr29, L"addata:sidhistory");
    wchar_t *attr30 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 49 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr30, L"addata:msds-allowedtoactonbehalfofotheridentity");
    wchar_t *attr31 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 23 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr31, L"addata:operatingsystem");
    wchar_t *attr32 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 34 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr32, L"addata:operatingsystemservicepack");
    wchar_t *attr33 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 19 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr33, L"addata:dnshostname");
    wchar_t *attr34 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 35 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr34, L"addata:ms-mcs-admpwdexpirationtime");
    wchar_t *attr35 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 14 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr35, L"addata:member");
    wchar_t *attr36 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 27 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr36, L"addata:ntsecuritydescriptor");
    wchar_t *attr37 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 26 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr37, L"addata:securityidentifier");
    wchar_t *attr38 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 17 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr38, L"addata:objectsid");
    wchar_t *attr39 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 18 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr39, L"addata:objectguid");
    wchar_t *attr40 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 22 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr40, L"addata:primarygroupid");
    wchar_t *attr41 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 17 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr41, L"addata:gpoptions");
    wchar_t *attr42 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 24 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr42, L"addata:unixuserpassword");
    wchar_t *attr43 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 18 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr43, L"addata:unicodepwd");
    wchar_t *attr45 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 18 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr45, L"addata:scriptpath");
    wchar_t *attr46 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 25 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr46, L"addata:distinguishedName");
    wchar_t *attr47 = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, 15 * sizeof(wchar_t));
    MSVCRT$wcscpy(attr47, L"addata:memberof");

    // We try to pull 46 attributes by default for each LDAP object
    wchar_t* attributeStrings[] = {
        attr1, attr2, attr3, attr4, attr5, attr6, attr7, attr8, attr9, attr10,
        attr11, attr12, attr13, attr14, attr15, attr16, attr17, attr18, attr19, attr20,
        attr21, attr22, attr23, attr24, attr25, attr26, attr27, attr28, attr29, attr30,
        attr31, attr32, attr33, attr34, attr35, attr36, attr37, attr38, attr39, attr40,
        attr41, attr42, attr43, attr45, attr46, attr47
    };

    // Buffer size for output when parsing XML
    // I think I have checks in place for all writes to this buffer
    // If a write operation needs more space it will increase the buffer size
    // Only needs to be big enough to handle one pull request
    // I guess maxElementsPerPull could also fix this if it errors?
    int OUTPUT_BUFFER_SIZE = 20;//565535;

    datap parser;
    // wchar_t * ip;
    WS_HEAP *heap = KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, (sizeof(WS_HEAP *)));
    WS_HEAP *heap2 = KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, (sizeof(WS_HEAP *)));
    // WS_HEAP* heap = heapbuff;
    int port;
    // Manually construct the XML based on example.xml
    HANDLE heapHandle = KERNEL32$GetProcessHeap();
    HRESULT hr = S_OK;
    WS_ERROR *error = NULL;
    WS_SERVICE_PROXY *channel = NULL;
    WS_SECURITY_BINDING *securityBindings[1];
    WS_TCP_SSPI_TRANSPORT_SECURITY_BINDING sspiBinding = {0};
    WS_SECURITY_DESCRIPTION securityDescription = {0};
    WS_SECURITY_PROPERTY securityProperty;
    WS_PROTECTION_LEVEL protectionLevel = WS_PROTECTION_LEVEL_SIGN_AND_ENCRYPT;
    WS_WINDOWS_INTEGRATED_AUTH_PACKAGE authPackage = WS_WINDOWS_INTEGRATED_AUTH_PACKAGE_SPNEGO;

    // Must be false for NTLM auth to work
    BOOL requireServerAuth = FALSE;
    //

    SECURITY_IMPERSONATION_LEVEL impersonationLevel = SecurityImpersonation; // SecurityIdentification;

    // BOF arguments
    BeaconDataParse(&parser, args, length);
    const wchar_t *userFQDN = (const wchar_t *)BeaconDataExtract(&parser, NULL);
    const wchar_t *userQuery = (const wchar_t *)BeaconDataExtract(&parser, NULL);
    const wchar_t *userAttributes = (const wchar_t *)BeaconDataExtract(&parser, NULL);
    const wchar_t *userBaseDN = (const wchar_t *)BeaconDataExtract(&parser, NULL);
    const wchar_t *userMaxElements = (const wchar_t *)BeaconDataExtract(&parser, NULL);
    
    // Max pull requests we will ever make to the DC
    // Might make this an argument?
    int MAX_PULLS = 50;

    const wchar_t** attributesToUse = NULL;//attributeStrings;
    int numAttributes = sizeof(attributeStrings) / sizeof(attributeStrings[0]);
    const wchar_t** customAttributeStrings = NULL;
    wchar_t* userAttributesCopy = NULL;
    int customAttributeCount = 0;
    // If user specified attributes
    // '\0' means an empty string and '*' means they specified all, which we will use the prebuild list for
    if(userAttributes[0] != '\0' && userAttributes[0] != '*'){
        // "samaccountname,distinguishedName,cn"
        if (MSVCRT$wcslen(userAttributes) > 0) {
            customAttributeCount = 1;
            // Loop throuh and count number of attributes specified by user
            const wchar_t* p = userAttributes;
            while (*p) {
                if (*p++ == L',') {
                    customAttributeCount++;
                }
            }
        }

        // If the user wants specific attributes instead of defaults
        if (customAttributeCount > 0) {
            // Alloc space for an array of pointers with enough elements
            customAttributeStrings = (const wchar_t**)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, customAttributeCount * sizeof(wchar_t*));
            if (customAttributeStrings == NULL) {
                BeaconPrintf(CALLBACK_ERROR, "Failed to allocate memory for custom attributes array");
                return;
            }

            userAttributesCopy = (wchar_t*)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, (MSVCRT$wcslen(userAttributes) + 1) * sizeof(wchar_t));
            if (userAttributesCopy == NULL) {
                BeaconPrintf(CALLBACK_ERROR, "Failed to allocate memory for userAttributes copy");
                KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, customAttributeStrings);
                return;
            }
            MSVCRT$wcscpy(userAttributesCopy, userAttributes);

            wchar_t* token;
            wchar_t* context = NULL;
            int i = 0;
            token = MSVCRT$wcstok(userAttributesCopy, L",", &context);
            while (token != NULL && i < customAttributeCount) {
                size_t tokenLen = MSVCRT$wcslen(token);
                wchar_t* attr = (wchar_t*)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, (tokenLen + 8) * sizeof(wchar_t)); // "addata:" is 7 chars + null terminator
                if (attr == NULL) {
                    BeaconPrintf(CALLBACK_ERROR, "Failed to allocate memory for attribute string");
                    for (int j = 0; j < i; j++) {
                        KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, (LPVOID)customAttributeStrings[j]);
                    }
                    KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, customAttributeStrings);
                    KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, userAttributesCopy);
                    return;
                }
                MSVCRT$wcscpy(attr, L"addata:");
                MSVCRT$wcscat(attr, token);
                customAttributeStrings[i++] = attr;
                token = MSVCRT$wcstok(NULL, L",", &context);
            }
            
            attributesToUse = customAttributeStrings;
            numAttributes = customAttributeCount;
        }
        BeaconPrintf(CALLBACK_OUTPUT, "Parsed %d user attributes",numAttributes);
    }

    // Explicitly load the DLL, required for BOFs.
    if (KERNEL32$LoadLibraryA("webservices.dll") == NULL)
    {
        BeaconPrintf(CALLBACK_ERROR, "Failed to load webservices.dll");
        return;
    }

    // Create an error object to get detailed error information.
    hr = WEBSERVICES$WsCreateError(NULL, 0, &error);
    if (FAILED(hr))
    {
        BeaconPrintf(CALLBACK_ERROR, "WsCreateError failed: 0x%08lx", hr);
        return;
    }

    // Setup the security binding.
    WS_DEFAULT_WINDOWS_INTEGRATED_AUTH_CREDENTIAL windowsCredential = {}; // zero out the struct
    windowsCredential.credential.credentialType = WS_DEFAULT_WINDOWS_INTEGRATED_AUTH_CREDENTIAL_TYPE;

    // Setup auth to use windows integrated auth, either Kerb or NTLM
    WS_SECURITY_BINDING_PROPERTY bindingprops[3];
    bindingprops[0].id = WS_SECURITY_BINDING_PROPERTY_WINDOWS_INTEGRATED_AUTH_PACKAGE;
    bindingprops[0].value = &authPackage;
    bindingprops[0].valueSize = sizeof(authPackage);

    bindingprops[1].id = WS_SECURITY_BINDING_PROPERTY_REQUIRE_SERVER_AUTH;
    bindingprops[1].value = &requireServerAuth;
    bindingprops[1].valueSize = sizeof(requireServerAuth);

    // Impersonation level required to allow server to pass AD WS auth to LDAP
    bindingprops[2].id = WS_SECURITY_BINDING_PROPERTY_ALLOWED_IMPERSONATION_LEVEL;
    bindingprops[2].value = &impersonationLevel;
    bindingprops[2].valueSize = sizeof(impersonationLevel);

    sspiBinding.binding.bindingType = WS_TCP_SSPI_TRANSPORT_SECURITY_BINDING_TYPE;
    sspiBinding.binding.properties = bindingprops;
    sspiBinding.binding.propertyCount = WsCountOf(bindingprops);
    sspiBinding.clientCredential = &windowsCredential.credential;

    securityBindings[0] = &sspiBinding.binding;

    // Setup the security property for protection level
    securityProperty.id = WS_SECURITY_PROPERTY_TRANSPORT_PROTECTION_LEVEL;
    securityProperty.value = &protectionLevel;
    securityProperty.valueSize = sizeof(protectionLevel);

    // Setup the overall security description
    securityDescription.securityBindings = securityBindings;
    securityDescription.securityBindingCount = 1;
    securityDescription.properties = &securityProperty;
    securityDescription.propertyCount = 1;

    // This is the max bytes that a server message can be
    // If we get a message larger than this it will throw a nice error
    // User can make the maxElementsPerPull argument smaller to fix this
    ULONG MAX_RECIEVE_SIZE = 10040000;
    WS_CHANNEL_PROPERTY channelProps[1];
    channelProps[0].id = WS_CHANNEL_PROPERTY_MAX_BUFFERED_MESSAGE_SIZE;
    channelProps[0].value = &MAX_RECIEVE_SIZE;
    channelProps[0].valueSize = sizeof(ULONG);

    hr = WEBSERVICES$WsCreateServiceProxy(
        WS_CHANNEL_TYPE_DUPLEX_SESSION,
        WS_TCP_CHANNEL_BINDING,
        &securityDescription,
        NULL,
        0,
        channelProps,
        1,
        &channel,
        error);

    if (FAILED(hr))
    {
        BeaconPrintf(CALLBACK_ERROR, "WsCreateServiceProxy failed: 0x%08lx", hr);

        WS_STRING errorString;
        if (SUCCEEDED(WEBSERVICES$WsGetErrorString(error, 0, &errorString)))
        {
            BeaconPrintf(CALLBACK_ERROR, "Error details: %.*ls\n", errorString.length, errorString.chars);
        }
        WEBSERVICES$WsFreeError(error);
        return;
    }

    /*
        This block will use the user provided FQDN to build a string in the format:
            net.tcp://<FQDN>:9389/ActiveDirectoryWebServices/Windows/Enumeration
    */
    WCHAR *urlBuffer = KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, (62 + MSVCRT$wcslen(userFQDN)) * sizeof(WCHAR));
    MSVCRT$wcscpy(urlBuffer, L"net.tcp://");
    MSVCRT$wcscat(urlBuffer, userFQDN);
    MSVCRT$wcscat(urlBuffer, L":9389/ActiveDirectoryWebServices/Windows/Enumeration");
    WS_ENDPOINT_ADDRESS address = {0};
    address.url.chars = urlBuffer;
    address.url.length = (62 + MSVCRT$wcslen(userFQDN)); //(sizeof(*urlBuffer) / sizeof(WCHAR)) - 1;

    BeaconPrintf(CALLBACK_OUTPUT, "Final connection string: %ls", urlBuffer);

    WS_XML_BUFFER *headBuff = NULL;
    WS_HEAP *headHeap = NULL;
    hr = WEBSERVICES$WsCreateHeap(65536, 4096, NULL, 0, &headHeap, error);
    hr = WEBSERVICES$WsCreateXmlBuffer(headHeap, NULL, 0, &headBuff, error);

    WS_XML_WRITER *headWriter = NULL;

    BOOL allowFragment = TRUE;
    WS_XML_WRITER_PROPERTY properties[1];
    properties[0].id = WS_XML_WRITER_PROPERTY_ALLOW_FRAGMENT;
    properties[0].value = &allowFragment;
    properties[0].valueSize = sizeof(allowFragment);

    hr = WEBSERVICES$WsCreateWriter(properties, 1, &headWriter, error);
    if (FAILED(hr))
    {
        BeaconPrintf(CALLBACK_ERROR, "WsCreateWriter failed: 0x%08lx", hr);
    }
    hr = WEBSERVICES$WsSetOutputToBuffer(headWriter, headBuff, NULL, 0, error);
    if (FAILED(hr))
    {
        BeaconPrintf(CALLBACK_ERROR, "WsSetOutputToBuffer failed: 0x%08lx", hr);
    }

    /*
    This next block adds a custom message header in the following format:
        <ad:instance>
            "ldap:389"
        </ad:instance>
    */
    BYTE *instanceElementHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 9);
    instanceElementHeap = (BYTE *)"instance";
    const WS_XML_STRING instanceElement = {8, instanceElementHeap};
    BYTE *addressNamespaceHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 37);
    addressNamespaceHeap = (BYTE *)"http://www.w3.org/2005/08/addressing";
    const WS_XML_STRING addressNamespaceString = {36, addressNamespaceHeap}; // ldap:389
    BYTE *adNamespaceHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 52);
    adNamespaceHeap = (BYTE *)"http://schemas.microsoft.com/2008/1/ActiveDirectory";
    const WS_XML_STRING adNamespace = {51, adNamespaceHeap};
    BYTE *adNamespaceBuff = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 3);
    adNamespaceBuff = (BYTE *)"ad";
    const WS_XML_STRING adNamespaceString = {2, adNamespaceBuff};
    BYTE *letteraNamespaceBuff = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 2);
    letteraNamespaceBuff = (BYTE *)"a";
    const WS_XML_STRING letteraString = {1, letteraNamespaceBuff};

    hr = WEBSERVICES$WsWriteStartElement(headWriter, &adNamespaceString, &instanceElement, &adNamespace, error); // <ad:instance> 
    if (FAILED(hr))
    {
        BeaconPrintf(CALLBACK_ERROR, "WsWriteStartElement for SelectionProperty failed: 0x%08lx", hr);
        return;
    }
    hr = WEBSERVICES$WsWriteChars(headWriter, L"ldap:389", 8, error);
    if (FAILED(hr))
    {
        BeaconPrintf(CALLBACK_ERROR, "WsWriteChars for SelectionProperty failed: 0x%08lx", hr);
        return;
    }
    hr = WEBSERVICES$WsWriteEndElement(headWriter, error); // </ad:instance>

    /*
    This next block adds a custom message header in the following format:
        <a:ReplyTo>
            <a:Address>http://www.w3.org/2005/08/addressing/anonymous</a:Address>
        </a:ReplyTo>
    */
    BYTE *replyToHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 8);
    replyToHeap = (BYTE *)"ReplyTo";
    const WS_XML_STRING replyToElement = {7, replyToHeap};
    BYTE *addressMeHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 8);
    addressMeHeap = (BYTE *)"Address";
    const WS_XML_STRING addressMeElement = {7, addressMeHeap};
    hr = WEBSERVICES$WsWriteStartElement(headWriter, &letteraString, &replyToElement, &addressNamespaceString, error); // <ad:ReplyTo>
    if (FAILED(hr))
    {
        BeaconPrintf(CALLBACK_ERROR, "WsWriteStartElement for replyToElement failed: 0x%08lx", hr);
        WS_STRING errorString;
        if (SUCCEEDED(WEBSERVICES$WsGetErrorString(error, 0, &errorString)))
        {
            BeaconPrintf(CALLBACK_ERROR, "Error details: %.*ls\n", errorString.length, errorString.chars);
        }
        return;
    }

    hr = WEBSERVICES$WsWriteStartElement(headWriter, NULL, &addressMeElement, &addressNamespaceString, error);  // <ad:Address>
    if (FAILED(hr))
    {
        BeaconPrintf(CALLBACK_ERROR, "WsWriteStartElement for addressMeElement failed: 0x%08lx", hr);
        return;
    }
    hr = WEBSERVICES$WsWriteChars(headWriter, L"http://www.w3.org/2005/08/addressing/anonymous", 46, error);
    if (FAILED(hr))
    {
        BeaconPrintf(CALLBACK_ERROR, "WsWriteStartElement for addressing/anonymous failed: 0x%08lx", hr);
        return;
    }
    hr = WEBSERVICES$WsWriteEndElement(headWriter, error); // </ad:Address>
    hr = WEBSERVICES$WsWriteEndElement(headWriter, error); // </ad:ReplyTo>
    hr = WEBSERVICES$WsFlushWriter(headWriter, 0, NULL, error);

    address.headers = headBuff;
    address.extensions = NULL;
    address.identity = NULL;
    // Done making our custom header

    BeaconPrintf(CALLBACK_OUTPUT, "Opening service proxy...");

    
    hr = WEBSERVICES$WsOpenServiceProxy(channel, (const WS_ENDPOINT_ADDRESS *)&address, NULL, error);
    if (FAILED(hr))
    {
        // Usually ends here if auth fails
        BeaconPrintf(CALLBACK_ERROR, "WsOpenServiceProxy failed: 0x%08lx", hr);
        return;
    }
    else
    {
        hr = WEBSERVICES$WsCreateHeap(65536 + 65536, 4096, NULL, 0, &heap, error);
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsCreateHeap failed: 0x%08lx", hr);
        }

        WS_XML_WRITER *xmlWriter = NULL;

        WS_XML_READER *xmlReader = NULL;
        hr = WEBSERVICES$WsCreateReader(NULL, 0, &xmlReader, error);
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsCreateReader failed: 0x%08lx", hr);
        }

        WS_XML_BUFFER *mybuff = NULL;

        hr = WEBSERVICES$WsCreateXmlBuffer(heap, NULL, 0, &mybuff, error);
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsCreateXmlBuffer failed: 0x%08lx", hr);
        }
        hr = WEBSERVICES$WsCreateWriter(NULL, 0, &xmlWriter, error);
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsCreateWriter failed: 0x%08lx", hr);
        }
        hr = WEBSERVICES$WsSetOutputToBuffer(xmlWriter, mybuff, NULL, 0, error);
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsSetOutputToBuffer failed: 0x%08lx", hr);
        }

        // Namespaces wsen
        BYTE *wsenLiteralHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 5);
        wsenLiteralHeap = (BYTE *)"wsen";
        const WS_XML_STRING wsenPrefixString = {4, wsenLiteralHeap};

        BYTE *wsenNamespaceHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 50);
        wsenNamespaceHeap = (BYTE *)"http://schemas.xmlsoap.org/ws/2004/09/enumeration";
        const WS_XML_STRING wsenNamespace = {49, wsenNamespaceHeap};

        BYTE *adlqNamespaceHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 70);
        adlqNamespaceHeap = (BYTE *)"http://schemas.microsoft.com/2008/1/ActiveDirectory/Dialect/LdapQuery";
        const WS_XML_STRING adlqNamespace = {69, adlqNamespaceHeap};

        // Element and attribute names
        BYTE *enumerateElementHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 10);
        enumerateElementHeap = (BYTE *)"Enumerate";
        const WS_XML_STRING enumerateElement = {9, enumerateElementHeap};

        BYTE *filterElementHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 7);
        filterElementHeap = (BYTE *)"Filter";
        const WS_XML_STRING filterElement = {6, filterElementHeap};

        BYTE *ldapQueryElementHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 10);
        ldapQueryElementHeap = (BYTE *)"LdapQuery";
        const WS_XML_STRING ldapQueryElement = {9, ldapQueryElementHeap};

        BYTE *baseObjectElementHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 11);
        baseObjectElementHeap = (BYTE *)"BaseObject";
        const WS_XML_STRING baseObjectElement = {10, baseObjectElementHeap};

        BYTE *scopeElementHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 6);
        scopeElementHeap = (BYTE *)"Scope";
        const WS_XML_STRING scopeElement = {5, scopeElementHeap};

        BYTE *selectionElementHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 10);
        selectionElementHeap = (BYTE *)"Selection";
        const WS_XML_STRING selectionElement = {9, selectionElementHeap};

        BYTE *selectionPropertyElementHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 18);
        selectionPropertyElementHeap = (BYTE *)"SelectionProperty";
        const WS_XML_STRING selectionPropertyElement = {17, selectionPropertyElementHeap};

        BYTE *dialectAttributeHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 8);
        dialectAttributeHeap = (BYTE *)"Dialect";
        WS_XML_STRING dialectAttribute = {7, dialectAttributeHeap};

        // Define attribute values as WS_XML_TEXT pointing to heap memory
        BYTE *dialectQueryValueHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 70);
        dialectQueryValueHeap = (BYTE *)"http://schemas.microsoft.com/2008/1/ActiveDirectory/Dialect/LdapQuery";
        WS_XML_STRING dialectQueryText = {69, dialectQueryValueHeap};

        BYTE *dialectXpathValueHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 74);
        dialectXpathValueHeap = (BYTE *)"http://schemas.microsoft.com/2008/1/ActiveDirectory/Dialect/XPath-Level-1";
        WS_XML_STRING dialectXpathText = {73, dialectXpathValueHeap};

        BYTE *aadNamespaceHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 57);
        aadNamespaceHeap = (BYTE *)"http://schemas.microsoft.com/2008/1/ActiveDirectory/Data";
        WS_XML_STRING aadNamespaceString = {56, aadNamespaceHeap};
        BYTE *addataHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 7);
        addataHeap = (BYTE *)"addata";
        WS_XML_STRING addataString = {6, addataHeap}; // xmlns
        BYTE *xmlnsHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 6);
        xmlnsHeap = (BYTE *)"xmlns";
        WS_XML_STRING xmlnsString = {5, xmlnsHeap}; // distinguishedName
        BYTE *distnamBuff = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 18);
        distnamBuff = (BYTE *)"distinguishedName";
        WS_XML_STRING distNameString = {17, distnamBuff};

        WS_BYTES bytes = {0};
        BYTE *emptystrHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 1);
        emptystrHeap = (BYTE *)"";
        WS_XML_STRING emptyStr = {0, emptystrHeap};
        WS_ATTRIBUTE_DESCRIPTION dialectDesc = {&dialectAttribute, &emptyStr, WS_XML_STRING_TYPE};
        WS_ATTRIBUTE_DESCRIPTION aadNameSpaceDesc = {&addataString, &xmlnsString, WS_XML_STRING_TYPE};

        hr = WEBSERVICES$WsWriteStartElement(xmlWriter, &wsenPrefixString, &enumerateElement, &wsenNamespace, error);
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsWriteStartElement for Enumerate failed: 0x%08lx", hr);
            return;
        }
        // <wsen:Filter Dialect="...">
        hr = WEBSERVICES$WsWriteStartElement(xmlWriter, &wsenPrefixString, &filterElement, &wsenNamespace, error);
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsWriteStartElement for Filter failed: 0x%08lx", hr);
            return;
        }
        hr = WEBSERVICES$WsWriteAttribute(xmlWriter, &dialectDesc, WS_WRITE_REQUIRED_VALUE, &dialectQueryText, 32, error);
        if (FAILED(hr))
        {
            WS_STRING errorString;
            BeaconPrintf(CALLBACK_ERROR, "WsWriteAttribute for Filter Dialect failed: 0x%08lx", hr);
            if (SUCCEEDED(WEBSERVICES$WsGetErrorString(error, 0, &errorString)))
            {
                BeaconPrintf(CALLBACK_ERROR, "Error details: %.*ls\n", errorString.length, errorString.chars);
            }
            return;
        }

        // <adlq:LdapQuery>
        hr = WEBSERVICES$WsWriteStartElement(xmlWriter, NULL, &ldapQueryElement, &adlqNamespace, error);
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsWriteStartElement for LdapQuery failed: 0x%08lx", hr);
            return;
        }
        // <adlq:Filter>
        hr = WEBSERVICES$WsWriteStartElement(xmlWriter, NULL, &filterElement, &adlqNamespace, error);
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsWriteStartElement for LdapQuery Filter failed: 0x%08lx", hr);
            return;
        }
        hr = WEBSERVICES$WsWriteChars(xmlWriter, userQuery, MSVCRT$wcslen(userQuery), error);
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsWriteChars for LdapQuery Filter failed: 0x%08lx", hr);
            return;
        }
        hr = WEBSERVICES$WsWriteEndElement(xmlWriter, error); // </adlq:Filter>
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsWriteEndElement for LdapQuery Filter failed: 0x%08lx", hr);
            return;
        }
        // <adlq:BaseObject>
        hr = WEBSERVICES$WsWriteStartElement(xmlWriter, NULL, &baseObjectElement, &adlqNamespace, error);
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsWriteStartElement for BaseObject failed: 0x%08lx", hr);
            return;
        }

        wchar_t *ldapPath;
        // Does this check if the user entered an empty string?
        if(userBaseDN[0] == '\0'){
            // Dynamically build the LDAP path from the FQDN
            size_t fqdnLen = MSVCRT$wcslen(userFQDN);
            size_t ldapPathLen = fqdnLen + (fqdnLen * 4) + 1; // Over-estimate for "DC=," replacements
            ldapPath = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, ldapPathLen * sizeof(wchar_t));
            if (ldapPath == NULL)
            {
                BeaconPrintf(CALLBACK_ERROR, "Failed to allocate memory for LDAP path");
                return;
            }

            // This loop and stuff will convert the FQDN into an LDAP base attribute
            const wchar_t *start = userFQDN;
            const wchar_t *end = userFQDN;
            BOOL first = TRUE;
            BOOL isHostname = TRUE;
            while (1)
            {
                while (*end != L'.' && *end != L'\0')
                {
                    end++;
                    // If this is the first section
                    if(isHostname && *end == L'.'){
                        end++;
                        start = end;
                        isHostname = FALSE;
                    }
                }

                if (end > start)
                {
                    if (!first)
                    {
                        MSVCRT$wcscat(ldapPath, L",");
                    }
                    MSVCRT$wcscat(ldapPath, L"DC=");

                    size_t token_len = end - start;
                    size_t current_ldap_len = MSVCRT$wcslen(ldapPath);
                    MSVCRT$wcsncpy(ldapPath + current_ldap_len, start, token_len);
                    ldapPath[current_ldap_len + token_len] = L'\0';

                    first = FALSE;
                }

                if (*end == L'\0')
                {
                    break;
                }
                end++;
                start = end;
            }
            // End of LDAP base code
        } else {
            size_t fqdnLen = MSVCRT$wcslen(userBaseDN);
            ldapPath = (wchar_t *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, fqdnLen * sizeof(wchar_t));
            MSVCRT$wcscpy(ldapPath, userBaseDN);
        }

        BeaconPrintf(CALLBACK_OUTPUT, "Built LDAP Path: %ls", ldapPath);
        hr = WEBSERVICES$WsWriteChars(xmlWriter, ldapPath, MSVCRT$wcslen(ldapPath), error);
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsWriteChars for BaseObject failed: 0x%08lx", hr);
            return;
        }
        hr = WEBSERVICES$WsWriteEndElement(xmlWriter, error); // </adlq:BaseObject>
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsWriteEndElement for BaseObject failed: 0x%08lx", hr);
            return;
        }
        // <adlq:Scope>
        hr = WEBSERVICES$WsWriteStartElement(xmlWriter, NULL, &scopeElement, &adlqNamespace, error);
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsWriteStartElement for Scope failed: 0x%08lx", hr);
            return;
        }
        hr = WEBSERVICES$WsWriteChars(xmlWriter, L"Subtree", 7, error);
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsWriteChars for Scope failed: 0x%08lx", hr);
            return;
        }
        hr = WEBSERVICES$WsWriteEndElement(xmlWriter, error); // </adlq:Scope>
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsWriteEndElement for Scope failed: 0x%08lx", hr);
            return;
        }
        hr = WEBSERVICES$WsWriteEndElement(xmlWriter, error); // </adlq:LdapQuery>
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsWriteEndElement for LdapQuery failed: 0x%08lx", hr);
            return;
        }
        hr = WEBSERVICES$WsWriteEndElement(xmlWriter, error); // </wsen:Filter>
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsWriteEndElement for Filter failed: 0x%08lx", hr);
            return;
        }
        // <ad:Selection Dialect="...">
        hr = WEBSERVICES$WsWriteStartElement(xmlWriter, NULL, &selectionElement, &adNamespace, error);
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsWriteStartElement for Selection failed: 0x%08lx", hr);
            return;
        }
        hr = WEBSERVICES$WsWriteAttribute(xmlWriter, &dialectDesc, WS_WRITE_REQUIRED_VALUE, &dialectXpathText, 32, error);
        hr = WEBSERVICES$WsWriteXmlnsAttribute(xmlWriter, &addataString, &aadNamespaceString, FALSE, error);

        int numAttributes = sizeof(attributeStrings) / sizeof(attributeStrings[0]);
        // If user didn't specify attributes
        if(userAttributes[0] == '\0' || userAttributes[0] == '*'){
            for (int i = 0; i < numAttributes; i++) {
                hr = WEBSERVICES$WsWriteStartElement(xmlWriter, NULL, &selectionPropertyElement, &adNamespace, error);
                hr = WEBSERVICES$WsWriteChars(xmlWriter, attributeStrings[i], MSVCRT$wcslen(attributeStrings[i]), error);
                hr = WEBSERVICES$WsWriteEndElement(xmlWriter, error);
            }
        } else {
            for (int i = 0; i < customAttributeCount; i++) {
                hr = WEBSERVICES$WsWriteStartElement(xmlWriter, NULL, &selectionPropertyElement, &adNamespace, error);
                hr = WEBSERVICES$WsWriteChars(xmlWriter, attributesToUse[i], MSVCRT$wcslen(attributesToUse[i]), error);
                hr = WEBSERVICES$WsWriteEndElement(xmlWriter, error);
            }
        }
        /*
            The above loops will create a set of XML tags like this:
                <ad:SelectionProperty>addata:samaccountname</ad:SelectionProperty>
                <ad:SelectionProperty>addata:distinguishedName</ad:SelectionProperty>
                <ad:SelectionProperty>addata:objectsid</ad:SelectionProperty>
        */

        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsWriteEndElement for SelectionProperty failed: 0x%08lx", hr);
            return;
        }
        hr = WEBSERVICES$WsWriteEndElement(xmlWriter, error); // </ad:Selection>
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsWriteEndElement for Selection failed: 0x%08lx", hr);
            return;
        }
        hr = WEBSERVICES$WsWriteEndElement(xmlWriter, error); // </wsen:Enumerate>
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsWriteEndElement for Enumerate failed: 0x%08lx", hr);
            WS_STRING errorString;
            if (SUCCEEDED(WEBSERVICES$WsGetErrorString(error, 0, &errorString)))
            {
                BeaconPrintf(CALLBACK_ERROR, "Error details: %.*ls\n", errorString.length, errorString.chars);
            }
            return;
        }

        hr = WEBSERVICES$WsFlushWriter(xmlWriter, 0, NULL, error);
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "WsFlushWriter failed: 0x%08lx", hr);
            return;
        }

        MessageBody request = {mybuff};

        WS_XML_BUFFER *resBuff = NULL;

        MessageBody *results = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, sizeof(MessageBody));
        
        // Perform enumerate request to DC
        hr = NetTcpBinding_Search_Enumerate(channel, &request, &results, heap, NULL, 0, NULL, error);
        if (FAILED(hr))
        {
            BeaconPrintf(CALLBACK_ERROR, "NetTcpBinding_Search_Enumerate failed: 0x%08lx", hr);
            WS_STRING errorString;
            if (SUCCEEDED(WEBSERVICES$WsGetErrorString(error, 0, &errorString)))
            {
                BeaconPrintf(CALLBACK_ERROR, "Error details: %.*ls\n", errorString.length, errorString.chars);
            }
        }
        else
        {
            // Set our reader buffer to the results of the enumerate request
            hr = WEBSERVICES$WsSetInputToBuffer(xmlReader, results->_any, NULL, 0, error);
            if (FAILED(hr))
            {
                BeaconPrintf(CALLBACK_ERROR, "WsSetInputToBuffer failed: 0x%08lx", hr);
            }
            const WS_XML_NODE *node;

            BOOL found = FALSE;
            WCHAR *urlBuffe2 = KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, (50) * sizeof(WCHAR));
            // While loop to parse resulting XML
            while (hr == S_OK)
            {
                // Read past start element `<something>`
                hr = WEBSERVICES$WsReadToStartElement(xmlReader, NULL, NULL, &found, error);
                if (hr == S_OK)
                {
                    if (!found)
                    {
                        ULONG bytesWritten = 0;
                        ULONG totalBytes = 0;
                        do
                        {
                            hr = WEBSERVICES$WsReadChars(xmlReader, urlBuffe2, (50) * sizeof(WCHAR), &bytesWritten, error);
                            if (SUCCEEDED(hr))
                            {
                                // BeaconPrintf(CALLBACK_OUTPUT, "Bytes read by XML Reader: %ls", urlBuffe2);
                            }
                            else
                            {
                                BeaconPrintf(CALLBACK_ERROR, "Failed to get bytes written from writer: 0x%08lx", hr);
                                WS_STRING errorString;
                                if (SUCCEEDED(WEBSERVICES$WsGetErrorString(error, 0, &errorString)))
                                {
                                    BeaconPrintf(CALLBACK_ERROR, "Error details: %.*ls\n", errorString.length, errorString.chars);
                                }
                            }
                            totalBytes = totalBytes + bytesWritten;
                        } while (bytesWritten > 0);
                        // If we find a GUID we can break out, read the node, and send the PULL requests
                        if (totalBytes == 36)
                        {
                            break;
                        }
                    }
                    // Read value of GUID from response
                    hr = WEBSERVICES$WsReadNode(xmlReader, error);
                    if (!SUCCEEDED(hr))
                    {
                        BeaconPrintf(CALLBACK_OUTPUT, "Trying to read GUID from enumeration response failed");
                        WS_STRING errorString;
                        if (SUCCEEDED(WEBSERVICES$WsGetErrorString(error, 0, &errorString)))
                        {
                            BeaconPrintf(CALLBACK_ERROR, "Error details: %.*ls\n", errorString.length, errorString.chars);
                        }
                    }
                }
            }
            
            // Allocate necessary strings for PULL rqeuest
            BYTE *pullElementHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 5);
            pullElementHeap = (BYTE *)"Pull";
            const WS_XML_STRING pullElementString = {4, pullElementHeap};
            BYTE *responseElementHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 19);
            responseElementHeap = (BYTE *)"EnumerationContext";
            const WS_XML_STRING enumerateResponseString = {18, responseElementHeap};
            BYTE *maxElementsHeap = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 12);
            maxElementsHeap = (BYTE *)"MaxElements";
            const WS_XML_STRING maxElementsString = {11, maxElementsHeap};
            int pullSize = 2;
            int pullNum = 0;
            BOOL foundResult = FALSE;
            
            // Start pulling data!
            // This could take a while (and generate a lot of traffic) if there is a lot of data returned by the LDAP query
            // I have a hard cap at MAX_PULLS set for right now to prevent infinite connections
            // Feel free to raise the max pulls amount if needed
            for(pullNum=0; pullNum<MAX_PULLS; pullNum++){
                int currentOutputSize = OUTPUT_BUFFER_SIZE;
                WS_XML_BUFFER *pullBuff = NULL;
                WS_HEAP *responseHeap = NULL;
                // This heap will store the de-serialized XML struct
                // If there is too much data it will throw a generic serialization error while reading
                hr = WEBSERVICES$WsCreateHeap(10040000, 4096, NULL, 0, &responseHeap, error);
                hr = WEBSERVICES$WsCreateXmlBuffer(heap, NULL, 0, &pullBuff, error);
                hr = WEBSERVICES$WsSetOutputToBuffer(xmlWriter, pullBuff, NULL, 0, error);
                hr = WEBSERVICES$WsWriteStartElement(xmlWriter, NULL, &pullElementString, &wsenNamespace, error); // <Pull>
                hr = WEBSERVICES$WsWriteStartElement(xmlWriter, NULL, &enumerateResponseString, &wsenNamespace, error); // <EnumerationContext>
                hr = WEBSERVICES$WsWriteChars(xmlWriter, urlBuffe2, 36, error);
                hr = WEBSERVICES$WsWriteEndElement(xmlWriter, error); // </EnumerationContext>
                hr = WEBSERVICES$WsWriteStartElement(xmlWriter, NULL, &maxElementsString, &wsenNamespace, error); // <MaxElements>

                // This check will populat the `MaxElements` value of the pull request in case individual LDAP objects have too much data for our response buffer
                if(userMaxElements[0] == '\0'){
                    //Default to 50 if user doesn't specify, arbitrary but fit for testing...
                    hr = WEBSERVICES$WsWriteChars(xmlWriter, L"50", 2, error);
                } else {
                    hr = WEBSERVICES$WsWriteChars(xmlWriter, userMaxElements, MSVCRT$wcslen(userMaxElements), error);
                }

                hr = WEBSERVICES$WsWriteEndElement(xmlWriter, error); // </MaxElements>
                hr = WEBSERVICES$WsWriteEndElement(xmlWriter, error); // </Pull>
                if (FAILED(hr))
                {
                    BeaconPrintf(CALLBACK_ERROR, "Creating Pull message failed: 0x%08lx", hr);
                    return;
                }
                
                MessageBody pullRequest = {pullBuff};
                MessageBody *pullResults = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, sizeof(MessageBody));
                
                // Submit the PULL request to the DC
                hr = NetTcpBinding_Search_Pull(channel, &pullRequest, &pullResults, responseHeap, NULL, 0, NULL, error);
                if (FAILED(hr))
                {
                    WS_STRING errorString;
                    if (SUCCEEDED(WEBSERVICES$WsGetErrorString(error, 0, &errorString)))
                    {
                        // This will happen when a single PULL response doesn't fit in our pullResults buffer
                        if(mystrcmp((char*)L"The size of the", (char*)errorString.chars,15*sizeof(wchar_t)) == 0){
                            BeaconPrintf(CALLBACK_ERROR, "Message recieved too large... reduce userMaxElements to pull less data per request");
                            break;
                        }
                        WS_FAULT* fault = NULL;
                        hr = WEBSERVICES$WsGetFaultErrorProperty(error, WS_FAULT_ERROR_PROPERTY_FAULT, &fault, sizeof(fault));
                        // This is all error handling to preven crashes
                        if (SUCCEEDED(hr))
                        {
                            // Print fault code
                            if (fault != NULL)
                            {
                                if(mystrcmp((char*)fault->code->subCode->value.localName.bytes,"InvalidEnumerationContext", fault->code->subCode->value.localName.length) == 0){
                                    BeaconPrintf(CALLBACK_OUTPUT, "Done pulling data :-)"); 
                                }
                                else{
                                    BeaconPrintf(CALLBACK_ERROR, "Unknown fault code: %.*s", fault->code->subCode->value.localName.length, fault->code->subCode->value.localName.bytes);
                                    // Print fault reason
                                    if (fault->reasonCount > 0 && fault->reasons)
                                    {
                                        BeaconPrintf(CALLBACK_ERROR, "Fault Reason: %.*ls", fault->reasons[0].text.length, fault->reasons[0].text.chars);
                                    }
                                }
                            } else {
                                BeaconPrintf(CALLBACK_ERROR, "Non-fault NetTcpBinding_Search_Pull error details: %.*ls", errorString.length, errorString.chars);
                            }
                        }
                        else
                        {
                             BeaconPrintf(CALLBACK_ERROR, "WsGetFaultErrorProperty failed: 0x%08lx", hr);
                        }
                    }
                    break;
                }

                // Set reading buffer to pullResults output buffer
                hr = WEBSERVICES$WsSetInputToBuffer(xmlReader, pullResults->_any, NULL, 0, error);
                if (FAILED(hr))
                {
                    BeaconPrintf(CALLBACK_ERROR, "WsSetInputToBuffer failed: 0x%08lx", hr);
                }

                char *response_buffer = (char *)KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, OUTPUT_BUFFER_SIZE);
                if (response_buffer == NULL)
                {
                    BeaconPrintf(CALLBACK_ERROR, "Failed to allocate memory for response buffer");
                    return;
                }
                char *current_pos = response_buffer;
                int remaining_size = OUTPUT_BUFFER_SIZE;
                BOOL printedRealNodeName = FALSE;
                // valueDepth *roughly* tracks how many nested elements in we are to the XML
                // This helps with formatting the output to be BofHound compatible
                // There is a better way to do this... unfortunately this is the first way I found that worked so here we are
                int valueDepth = 0;

                while (hr == S_OK)
                {
                    // Read info about the current node
                    hr = WEBSERVICES$WsGetReaderNode(xmlReader, &node, error);
                    if (FAILED(hr) || node->nodeType == WS_XML_NODE_TYPE_EOF)
                    {
                        break;
                    }
                    // If we are at the start of a new element, check if the name is an LDAP attribute
                    if (node->nodeType == WS_XML_NODE_TYPE_ELEMENT)
                    {
                        WS_XML_ELEMENT_NODE* elementNode = (WS_XML_ELEMENT_NODE*) node;
                        WS_XML_STRING *nodename = elementNode->localName;

                        // Skip `<value>` tag since it's on all elements
                        if( !(nodename->length==5 && nodename->bytes[0]=='v'&& nodename->bytes[1]=='a'&& nodename->bytes[2]=='l'&& nodename->bytes[3]=='u'&& nodename->bytes[4]=='e')){
                            if(valueDepth == 2){
                                current_pos--;
                                current_pos--;
                                *current_pos = '\n';
                                current_pos++;
                                valueDepth = 0;
                                remaining_size++;
                            } else{
                                valueDepth--;
                            }

                            // If we are in the negatives it means we are at a new object
                            if(valueDepth == -1){
                                int backSpaces = 0;
                                //Backspace to the last newline or the start of the buffer lol
                                while(*current_pos != '\n' && current_pos != response_buffer){
                                    current_pos--;
                                    backSpaces++;
                                }
                                if(backSpaces > 0){
                                    backSpaces--;
                                    current_pos++;
                                }
                                valueDepth = 0;
                                // If we already printed a seperator we can skip this
                                if(*(current_pos-2) != '-'){
                                    checkBuffSize(&response_buffer, &current_pos, &currentOutputSize, &remaining_size, (21 + backSpaces));
                                    memcpy(current_pos, "--------------------\n", 21);
                                    remaining_size= remaining_size - 21 + backSpaces;
                                    current_pos+=21;
                                }
                            } else {
                                //If this is EndOfSequence we need to replace with a line
                                if(mystrcmp((char*)"EndOfSequence", (char*)nodename->bytes,nodename->length) == 0){
                                    checkBuffSize(&response_buffer, &current_pos, &currentOutputSize, &remaining_size, 21);
                                    memcpy(current_pos, "--------------------\n", 21);
                                    remaining_size= remaining_size - 21;
                                    current_pos+=21;
                                } else {
                                    checkBuffSize(&response_buffer, &current_pos, &currentOutputSize, &remaining_size, (nodename->length)+2);
                                    memcpy(current_pos, nodename->bytes, nodename->length);
                                    current_pos += nodename->length;
                                    remaining_size-=nodename->length;
                                    *current_pos = ':';
                                    current_pos++;
                                    remaining_size--;
                                    *current_pos = ' ';
                                    current_pos++;
                                    remaining_size--;
                                    printedRealNodeName = TRUE;
                                }
                            }
                        } else {
                            if(valueDepth <= 1){
                                valueDepth++;
                                if(valueDepth == 2){
                                    checkBuffSize(&response_buffer, &current_pos, &currentOutputSize, &remaining_size, 1);
                                    // If we get here it means we need to replace the last \n with a , to start a list of attributes
                                    // Ends up when we have multiple `<value>` tags in a row that we need to print as a list on one line
                                    current_pos--;
                                    *current_pos = ',';
                                    current_pos++;
                                    *current_pos = ' ';
                                    current_pos++;
                                    remaining_size--;
                                }
                            }
                        }
                    }
                    // If this is a text node AND we didn't just print a divider
                    // First value after divider is a GUID we don't care about
                    if(node->nodeType == WS_XML_NODE_TYPE_TEXT && (*(current_pos-2) != '-'))
                    {
                        foundResult = TRUE;
                        BOOL contentRead = FALSE;
                            // If the last key read was objectSid, we know this is a b64 value
                            // annnnnd we have to decode it so bofHound works correctly...
                            if(mystrcmp((char*)"objectSid: ", (char*)(current_pos-11),11) == 0){
                                WS_XML_TEXT_NODE* textNode = (WS_XML_TEXT_NODE*)node;
                                ULONG bytesRead = 0;
                                BYTE *rawSid = KERNEL32$HeapAlloc(heapHandle, HEAP_ZERO_MEMORY, 1024);
                                hr = WEBSERVICES$WsReadBytes(
                                    xmlReader,
                                    rawSid,
                                    1024,
                                    &bytesRead,
                                    error);

                                if (SUCCEEDED(hr) && bytesRead > 0)
                                {
                                    char* sidString = bytesToSid(rawSid, bytesRead);
                                    
                                    if (sidString) {
                                        size_t sidStringLen = MSVCRT$strlen(sidString);
                                        checkBuffSize(&response_buffer, &current_pos, &currentOutputSize, &remaining_size, sidStringLen);
                                        memcpy(current_pos, sidString, sidStringLen);
                                        current_pos += sidStringLen;
                                        remaining_size -= sidStringLen;
                                        contentRead = TRUE;
                                        KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, sidString);
                                    }
                                    // contentRead = TRUE;
                                    // current_pos += bytesRead;
                                    // remaining_size -= bytesRead;
                                } 
                                if(FAILED(hr)){
                                    BeaconPrintf(CALLBACK_ERROR, "WsReadBytes failed... probably full callback buffer");
                                    break;
                                }
                            } else {
                                ULONG bytesRead;
                                do
                                {

                                    if(remaining_size <= 5){
                                        checkBuffSize(&response_buffer, &current_pos, &currentOutputSize, &remaining_size, 4096);
                                    }

                                    hr = WEBSERVICES$WsReadCharsUtf8(
                                        xmlReader,
                                        (BYTE*)current_pos,
                                        remaining_size > 1 ? remaining_size - 1 : 0,
                                        &bytesRead,
                                        error);

                                    if (FAILED(hr))
                                    {
                                        BeaconPrintf(CALLBACK_ERROR, "WsReadCharsUtf8 failed...");
                                        break;
                                    }

                                    if (bytesRead > 0)
                                    {
                                        contentRead = TRUE;
                                        current_pos += bytesRead;
                                        remaining_size -= bytesRead;
                                    }
                                }
                                while (bytesRead > 0);
                            }
                            if (FAILED(hr))
                            {
                                break;
                            }

                            // Add a newline after reading the content of a text node.
                            if (contentRead)
                            {
                                checkBuffSize(&response_buffer, &current_pos, &currentOutputSize, &remaining_size, 4);
                                if(valueDepth == 2){
                                    *current_pos = ',';
                                    current_pos++;
                                    *current_pos = ' ';
                                    remaining_size--;
                                    remaining_size--;
                                } else {
                                    *current_pos = '\n';
                                    remaining_size--;
                                }
                                current_pos++;
                            }
                        // WsReadCharsUtf8 has already advanced the reader.
                    }
                    else
                    {
                        // For non-text nodes, just advance the reader.
                        hr = WEBSERVICES$WsReadNode(xmlReader, error);
                    }
                }
                // If the LDAP query returned nothing...
                if(!foundResult){
                    checkBuffSize(&response_buffer, &current_pos, &currentOutputSize, &remaining_size, 30);
                    memcpy(current_pos, "LDAP query returned no data\n", 29);
                    remaining_size= remaining_size - 29;
                    current_pos+=29;
                }
                checkBuffSize(&response_buffer, &current_pos, &currentOutputSize, &remaining_size, (21 + 1));
                memcpy(current_pos, "--------------------\n", 21);
                remaining_size= remaining_size - 21;
                current_pos+=21;
                *current_pos = '\0';
                BeaconPrintf(CALLBACK_OUTPUT, "%s", response_buffer);


            //Free heap so we can rebuild with less elements
            WEBSERVICES$WsFreeHeap(responseHeap);
            }
            if(pullNum >= MAX_PULLS){
                BeaconPrintf(CALLBACK_ERROR, "MAX_PULLS value hit, that's a lot a data...");
            }
        }
    }

    // Cleanup
    HANDLE processHeap = KERNEL32$GetProcessHeap();

    // Free attribute strings
    int numAttributesToFree = sizeof(attributeStrings) / sizeof(attributeStrings[0]);
    for (int i = 0; i < numAttributesToFree; i++)
    {
        KERNEL32$HeapFree(processHeap, 0, (LPVOID)attributeStrings[i]);
    }

    // Free memory allocated with HeapAlloc
    KERNEL32$HeapFree(processHeap, 0, urlBuffer);
    KERNEL32$HeapFree(processHeap, 0, heap2);

    if (headWriter != NULL)
    {
        WEBSERVICES$WsFreeWriter(headWriter);
    }
    if (heap != NULL)
    {
        WEBSERVICES$WsFreeHeap(heap);
    }
    if (headHeap != NULL)
    {
        WEBSERVICES$WsFreeHeap(headHeap);
    }

    if (channel != NULL)
    {
        WEBSERVICES$WsCloseServiceProxy(channel, NULL, NULL);
        WEBSERVICES$WsFreeServiceProxy(channel);
    }
    if (error != NULL)
    {
        WEBSERVICES$WsFreeError(error);
    }

}