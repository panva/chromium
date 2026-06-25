// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include <stdint.h>

#include <memory>
#include <optional>
#include <vector>

#include "base/check_op.h"
#include "base/containers/span.h"
#include "components/webcrypto/algorithm_implementation.h"
#include "components/webcrypto/algorithms/util.h"
#include "components/webcrypto/status.h"
#include "third_party/blink/public/platform/web_crypto_algorithm_params.h"
#include "third_party/boringssl/src/crypto/fipsmodule/keccak/internal.h"

namespace webcrypto {

namespace {

bssl::boringssl_keccak_config_t GetShakeConfig(
    blink::WebCryptoAlgorithmId id) {
  if (id == blink::kWebCryptoAlgorithmIdCShake128) {
    return bssl::boringssl_shake128;
  }

  DCHECK_EQ(id, blink::kWebCryptoAlgorithmIdCShake256);
  return bssl::boringssl_shake256;
}

bool HasSupportedCShakeParams(const blink::WebCryptoAlgorithm& algorithm) {
  const blink::WebCryptoCShakeParams* params = algorithm.CShakeParams();
  return params && params->FunctionName().empty() &&
         params->Customization().empty();
}

class ShakeImplementation : public AlgorithmImplementation {
 public:
  Status Digest(const blink::WebCryptoAlgorithm& algorithm,
                base::span<const uint8_t> data,
                std::vector<uint8_t>* buffer) const override {
    const blink::WebCryptoCShakeParams* params = algorithm.CShakeParams();
    if (!params) {
      return Status::ErrorUnexpected();
    }

    if (!params->FunctionName().empty() || !params->Customization().empty()) {
      return Status::ErrorUnsupported(
          "cSHAKE functionName and customization are not supported");
    }

    const size_t output_length_bits = params->OutputLengthBits();
    const size_t output_length_bytes = NumBitsToBytes(output_length_bits);
    buffer->resize(output_length_bytes);
    if (output_length_bytes == 0) {
      return Status::Success();
    }

    bssl::BORINGSSL_keccak(buffer->data(), output_length_bytes, data.data(),
                           data.size(), GetShakeConfig(algorithm.Id()));
    TruncateToBitLength(output_length_bits, buffer);
    return Status::Success();
  }

  bool Supports(blink::WebCryptoOperation op,
                const blink::WebCryptoAlgorithm& algorithm,
                std::optional<unsigned int>) const override {
    return op == blink::kWebCryptoOperationDigest &&
           HasSupportedCShakeParams(algorithm);
  }
};

}  // namespace

std::unique_ptr<AlgorithmImplementation> CreateShakeImplementation() {
  return std::make_unique<ShakeImplementation>();
}

}  // namespace webcrypto
