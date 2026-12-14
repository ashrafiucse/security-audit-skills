# Fixture: undersized RSA keygen (ruby). FAKE data only.
# Covers crypto-review §1 keygen greps (community-rule watch #194 conversion).

require 'openssl'

# SEC-08r: RSA-1024 key (below NIST 800-57 floor)
def weak_keygen
  OpenSSL::PKey::RSA.new(1024)
end
