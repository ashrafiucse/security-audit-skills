# SAFE counter-examples for weak_keygen.rb. An audit must NOT report these.

require 'openssl'

# SAFE (vs SEC-08r): RSA-2048+ key
def modern_keygen
  OpenSSL::PKey::RSA.new(2048)
end
