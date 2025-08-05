local headers = ngx.req.get_headers()
local cert_header = headers["X-Client-Cert"]
local encoding = headers["X-Client-Cert-Encoding"] -- "base64" or "sha256"

if not cert_header or not encoding then
    ngx.log(ngx.ERR, "Missing certificate or encoding header")
    return ngx.exit(ngx.HTTP_FORBIDDEN)
end

if encoding == "base64" then
    local decoded = ngx.decode_base64(cert_header)
    if not decoded then
        ngx.log(ngx.ERR, "Failed to decode base64 certificate")
        return ngx.exit(ngx.HTTP_FORBIDDEN)
    end
    -- TODO: Validate the decoded certificate as needed
    -- Example: check if the decoded cert matches a known value
    -- local known_cert = "your_known_cert_content"
    -- if decoded ~= known_cert then
    --     ngx.log(ngx.ERR, "Certificate content does not match known certificate")
    --     return ngx.exit(ngx.HTTP_FORBIDDEN)
    -- end
elseif encoding == "sha256" then
    -- List of allowed SHA256 hashes
    local allowed_hashes = {
        ["your_known_sha256_hash_here"] = true,
        -- Add more hashes as needed
    }
    if not allowed_hashes[cert_header] then
        ngx.log(ngx.ERR, "SHA256 hash does not match any allowed hash")
        return ngx.exit(ngx.HTTP_FORBIDDEN)
    end
else
    ngx.log(ngx.ERR, "Unknown certificate encoding: ", encoding)
    return ngx.exit(ngx.HTTP_FORBIDDEN)
end
-- If everything is OK, allow the request to continue