#pragma once
#include "ProtocolInternal.h"
#include <iiNetwork/Http.h>

namespace ii::network::detail
{
inline bool token(std::string_view text)
{
    if (text.empty()) return false;
    for (unsigned char c : text)
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              std::string_view("!#$%&'*+-.^_`|~").find(static_cast<char>(c)) != std::string_view::npos))
            return false;
    return true;
}
inline bool header_value(std::string_view text)
{
    for (unsigned char c : text) if ((c < 32 && c != '\t') || c == 127) return false;
    return true;
}
// When requested, populate a direct numeric address from the same validated
// URL. Leave hostnames, proxy resolution and local sockets to the backend.
bool http_url(std::string_view, std::string* direct_ipv4=nullptr);
bool http_request(const HttpRequest&, std::string* direct_ipv4=nullptr);
} // namespace ii::network::detail
