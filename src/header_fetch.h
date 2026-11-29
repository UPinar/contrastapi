#ifndef HEADER_FETCH_H
#define HEADER_FETCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "header_check.h"
#include "http.h"
#include "macro.h"
#include "validate.h"

#define HEADER_FETCH_PORT 443

#define HEADER_FETCH_HTTP_PORT 80

#define HEADER_FETCH_DEADLINE_MS 5000

#define HEADER_FETCH_MAX_REDIRECT_COUNT 5

#define HEADER_FETCH_MAX_REQUEST_COUNT 10

#define HEADER_FETCH_MAX_URL_BYTE_COUNT 4096

#define HEADER_FETCH_ADDRESS_NOT_GLOBALLY_REACHABLE_REFUSAL_MESSAGE   "hostname resolves to an address that is not globally reachable"

#define HEADER_FETCH_RESOLVE_FAILED_MESSAGE  "the host name did not resolve"
#define HEADER_FETCH_CONNECT_FAILED_MESSAGE  "no address of the site took a connection on port " MACRO_STR(HEADER_FETCH_PORT)
#define HEADER_FETCH_TIMEOUT_MESSAGE         "the site did not answer in time: a connection may take " MACRO_STR(HTTP_CONNECT_TIMEOUT_MS) " ms, and the whole fetch " MACRO_STR(HEADER_FETCH_DEADLINE_MS) " ms"
#define HEADER_FETCH_TLS_FAILED_MESSAGE      "the TLS handshake with the site failed, or its certificate did not verify; call ssl_check to see why"

#define HEADER_FETCH_URL_UNPARSABLE_MESSAGE               "url is not a valid http or https URL"
#define HEADER_FETCH_URL_USER_INFO_MESSAGE                "url must not carry a user name or a password"
#define HEADER_FETCH_URL_TOO_LONG_MESSAGE                 "url is longer than " MACRO_STR(HEADER_FETCH_MAX_URL_BYTE_COUNT) " bytes"
#define HEADER_FETCH_URL_SCHEME_NOT_FOLLOWED_MESSAGE      "url must be an http or https URL"
#define HEADER_FETCH_URL_PORT_NOT_ALLOWED_MESSAGE         "url must use port 80 for http or port 443 for https"
#define HEADER_FETCH_URL_IP_ADDRESS_NOT_FOLLOWED_MESSAGE  "url host must be a name, not an IP address"
#define HEADER_FETCH_URL_HOST_NOT_PUBLIC_MESSAGE          "url host must be a public DNS name; write an internationalized name in punycode (xn--)"
#define HEADER_FETCH_URL_CONNECT_FAILED_MESSAGE           "no address of the host took a connection on the port of the url"

typedef enum {
  HEADER_FETCH_URL_OK = 0,
  HEADER_FETCH_URL_UNPARSABLE,
  HEADER_FETCH_URL_USER_INFO,
  HEADER_FETCH_URL_TOO_LONG
} HeaderFetchUrlStatus_t;

typedef enum {
  HEADER_FETCH_HOP_RULE_SAME_SITE = 0,
  HEADER_FETCH_HOP_RULE_ANY_PUBLIC_HOST
} HeaderFetchHopRule_t;

typedef enum {
  HEADER_FETCH_STOP_FINAL_ANSWER = 0,
  HEADER_FETCH_STOP_REQUEST_LIMIT,
  HEADER_FETCH_STOP_LOOP,
  HEADER_FETCH_STOP_LOCATION_INVALID,
  HEADER_FETCH_STOP_LOCATION_TOO_LONG,
  HEADER_FETCH_STOP_OFF_SITE,
  HEADER_FETCH_STOP_SCHEME_NOT_FOLLOWED,
  HEADER_FETCH_STOP_PORT_NOT_ALLOWED,
  HEADER_FETCH_STOP_IP_ADDRESS_NOT_FOLLOWED,
  HEADER_FETCH_STOP_HOST_NOT_PUBLIC,
  HEADER_FETCH_STOP_PERMISSION_REFUSED,
  HEADER_FETCH_STOP_THROTTLED,
  HEADER_FETCH_STOP_DEADLINE,
  HEADER_FETCH_STOP_REQUEST_FAILED
} HeaderFetchStopReason_t;

typedef enum {
  HEADER_FETCH_PERMISSION_ALLOWED = 0,
  HEADER_FETCH_PERMISSION_REFUSED,
  HEADER_FETCH_PERMISSION_THROTTLED
} HeaderFetchPermission_t;

typedef struct {
  const char*  mp_host;
  const char*  mp_pathAndQuery;
} HeaderFetchTarget_t;

typedef HeaderFetchPermission_t (*HeaderFetchAskPermissionFunction_t)(void* permission_context, const HeaderFetchTarget_t* target, unsigned* retry_after_seconds_out);

typedef struct {
  HeaderFetchHopRule_t                m_hopRule;
  size_t                              m_maxBodyByteCount;
  const char* const*                  mp_headerNamesToCapture;
  HeaderFetchAskPermissionFunction_t  m_askPermission;
  void*                               mp_permissionContext;
} HeaderFetchPolicy_t;

typedef struct {
  char*        mp_url;
  int          m_httpStatus;
  HttpError_t  m_error;
  bool         m_isUserInfoDropped;
  char*        mp_refresh;
} HeaderFetchHop_t;

typedef struct {
  HeaderFetchStopReason_t  m_stopReason;
  HeaderFetchHop_t         ma_hops[HEADER_FETCH_MAX_REQUEST_COUNT];
  int                      m_hopCount;
  char*                    mp_unfollowedUrl;
  char*                    mp_invalidLocation;
  unsigned                 m_retryAfterSeconds;
  char**                   mp_capturedHeaderValues;
  int                      m_capturedHeaderValueCount;
  size_t                   m_setCookieCopyCount;
  char*                    mp_body;
  size_t                   m_bodyLen;
  bool                     m_isBodyCut;
} HeaderFetchChain_t;

typedef struct {
  int     m_httpStatus;
  char*   mp_url;
  int     m_followedRedirectCount;
  char*   mp_unfollowedRedirectUrl;
  bool    m_isRedirectLimitReached;
  char**  mp_capturedHeaderValues;
  int     m_capturedHeaderValueCount;
  size_t  m_setCookieCopyCount;
} HeaderFetchResult_t;

#define HEADERSCHECK_CHECKED_AT_TEXT_SIZE 21

typedef struct {
  char  ma_hostname[VALIDATE_DOMAIN_NAME_MAX_LEN + 1];
  bool  m_isFullHeaderValueIncluded;
} HEADERSCHECKParams_t;

typedef struct {
  HeaderFetchResult_t   m_fetchResult;
  HeaderCheckReport_t   m_report;
  char                  ma_checkedAt[HEADERSCHECK_CHECKED_AT_TEXT_SIZE];
} HEADERSCHECKRecord_t;

typedef struct {
  char  ma_url[HEADER_FETCH_MAX_URL_BYTE_COUNT + 1];
} REDIRECTCHAINParams_t;

typedef struct {
  HeaderFetchChain_t  m_chain;
  char                ma_checkedAt[HEADERSCHECK_CHECKED_AT_TEXT_SIZE];
} REDIRECTCHAINRecord_t;

HttpError_t             header_fetch_fetchChain     (const char* first_url, const HeaderFetchPolicy_t* policy, int64_t deadline_ms, HeaderFetchChain_t* chain_out);
void                    header_fetch_chainFree      (HeaderFetchChain_t* chain);
HttpError_t             header_fetch_chainError     (const HeaderFetchChain_t* chain);
HttpError_t             header_fetch_fetchHomePage  (const char* hostname, HeaderFetchResult_t* result_out);
void                    header_fetch_resultFree     (HeaderFetchResult_t* result);
HeaderFetchUrlStatus_t  header_fetch_writeNormalUrl (const char* url, char* normal_url_out, size_t normal_url_size);

#endif
