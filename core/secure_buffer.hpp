#pragma once

#include <cstddef>
#include <cstring>
#include <memory>
#include <string_view>

#ifdef _WIN32
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #ifndef NOMINMAX
        #define NOMINMAX
    #endif
    #include <windows.h>
#endif

namespace xoan {

class SecureBuffer {
public:
    // 1. Default constructor: creates an empty, safe state
    SecureBuffer() noexcept = default;

    // 2. Value constructor: copies secret bytes into a controlled heap buffer
    explicit SecureBuffer(std::string_view input) {
        if (input.empty()) {
            return;
        }
        size_ = input.size();
        data_ = std::make_unique<char[]>(size_ + 1);
        std::memcpy(data_.get(), input.data(), size_);
        data_[size_] = '\0';
    }

    // 3. Destructor: scrubs memory before freeing it
    ~SecureBuffer() noexcept {
        wipe();
    }

    // 4. Delete copy operations: forbid accidental secret duplication
    SecureBuffer(const SecureBuffer&) = delete;
    SecureBuffer& operator=(const SecureBuffer&) = delete;

    // 5. Move constructor: transfer ownership without copying bytes
    SecureBuffer(SecureBuffer&& other) noexcept
        : data_(std::move(other.data_)), size_(other.size_) {
        other.size_ = 0;
    }

    // 6. Move assignment: wipe current secret first, then take ownership
    SecureBuffer& operator=(SecureBuffer&& other) noexcept {
        if (this != &other) {
            wipe();
            data_ = std::move(other.data_);
            size_ = other.size_;
            other.size_ = 0;
        }
        return *this;
    }

    // Explicitly zeroize and release memory early
    void wipe() noexcept {
        if (data_ != nullptr && size_ > 0) {
            const std::size_t total_bytes = size_ + 1;
#ifdef _WIN32
            SecureZeroMemory(data_.get(), total_bytes);
#else
            volatile unsigned char* p =
                reinterpret_cast<volatile unsigned char*>(data_.get());
            for (std::size_t i = 0; i < total_bytes; ++i) {
                p[i] = 0;
            }
    #if defined(__GNUC__) || defined(__clang__)
            asm volatile("" : : "r"(p) : "memory");
    #endif
#endif
        }
        data_.reset();
        size_ = 0;
    }

    // Read-only accessors (never allocate or copy)
    const char* data() const noexcept {
        return data_ ? data_.get() : "";
    }

    std::size_t size() const noexcept {
        return size_;
    }

    bool empty() const noexcept {
        return size_ == 0;
    }

    std::string_view view() const noexcept {
        return std::string_view(data(), size_);
    }

    // Constant-time equality check (used to group identical passwords)
    bool operator==(const SecureBuffer& other) const noexcept {
        if (size_ != other.size_) {
            return false;
        }
        unsigned char diff = 0;
        for (std::size_t i = 0; i < size_; ++i) {
            diff |= static_cast<unsigned char>(data_[i]) ^
                    static_cast<unsigned char>(other.data_[i]);
        }
        return diff == 0;
    }

    bool operator!=(const SecureBuffer& other) const noexcept {
        return !(*this == other);
    }

private:
    std::unique_ptr<char[]> data_ = nullptr;
    std::size_t size_ = 0;
};

} // namespace xoan