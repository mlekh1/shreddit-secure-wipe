#ifndef WIPE_ENGINE_H
#define WIPE_ENGINE_H

#include <string>
#include <vector>
#include <chrono>
#include <functional>
#include <random>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>

namespace Shreddit {

// Enums
enum class WipeMethod {
    CLEAR,    // Single pass overwrite
    PURGE,    // Cryptographic erase
    DESTROY   // Multiple pass overwrite
};

enum class WipeStatus {
    IN_PROGRESS,
    COMPLETED,
    FAILED,
    CANCELLED
};

// Data structures
struct StorageDevice {
    std::string id;
    std::string name;
    std::string path;
    std::string type;
    uint64_t capacity;
    bool isSystem;
    bool isRemovable;
    std::string fileSystem;
    bool isSSD;
    bool hasHPA;
    bool hasDCO;
};

struct NISTCompliance {
    std::string level;
    bool compliant;
    struct {
        bool clear;
        bool purge;
        bool destroy;
    } requirements;
    std::vector<std::string> recommendations;
};

struct DeviceAnalysis {
    std::string devicePath;
    std::string deviceType;
    uint64_t capacity;
    std::string fileSystem;
    bool hasHPA;
    bool hasDCO;
    bool isSSD;
    WipeMethod recommendedMethod;
    std::string estimatedDuration;
    NISTCompliance nistCompliance;
};

struct WipeOptions {
    bool includeHPA = false;
    bool includeDCO = false;
    bool verifyWipe = true;
    bool generateCertificate = true;
    bool simulation = false;
};

struct WipeVerification {
    bool verified;
    std::string method;
    std::chrono::system_clock::time_point timestamp;
    std::string error;
};

struct WipeResult {
    std::string devicePath;
    WipeMethod method;
    std::chrono::system_clock::time_point startTime;
    std::chrono::system_clock::time_point endTime;
    WipeStatus status;
    bool success;
    std::string error;
    DeviceAnalysis analysis;
    WipeVerification verification;
};

// Progress callback type
using ProgressCallback = std::function<void(int progress, const std::string& status)>;

// Main WipeEngine class
class WipeEngine {
public:
    WipeEngine();
    ~WipeEngine();

    // Initialization and cleanup
    void initialize();
    void cleanup();

    // Device detection and analysis
    std::vector<StorageDevice> detectStorageDevices();
    DeviceAnalysis analyzeDevice(const std::string& devicePath);

    // Wiping operations
    WipeResult wipeDevice(const std::string& devicePath, 
                         WipeMethod method, 
                         const WipeOptions& options = {},
                         ProgressCallback progressCallback = nullptr);

    // Certificate operations
    std::string generateCertificate(const WipeResult& result);
    bool verifyCertificate(const std::string& certificateJson);

    // Utility methods
    std::string getSystemInfo();
    bool isDeviceAccessible(const std::string& devicePath);
    WipeMethod recommendWipeMethod(const std::string& devicePath);
    std::string estimateWipeDuration(const std::string& devicePath);

private:
    // Platform-specific device detection
    std::vector<StorageDevice> detectWindowsDevices();
    std::vector<StorageDevice> detectLinuxDevices();
    std::vector<StorageDevice> detectMacOSDevices();

    // Wipe execution methods
    void executeClearWipe(const std::string& devicePath, 
                         const WipeOptions& options,
                         ProgressCallback progressCallback);
    void executePurgeWipe(const std::string& devicePath, 
                         const WipeOptions& options,
                         ProgressCallback progressCallback);
    void executeDestroyWipe(const std::string& devicePath, 
                           const WipeOptions& options,
                           ProgressCallback progressCallback);

    // Helper methods
    void executePatternWipe(const std::string& devicePath, 
                           const std::vector<char>& pattern,
                           ProgressCallback progressCallback);
    void executeATASecureErase(const std::string& devicePath, 
                              ProgressCallback progressCallback);
    void executeCryptographicWipe(const std::string& devicePath, 
                                 const WipeOptions& options,
                                 ProgressCallback progressCallback);

    // Verification
    WipeVerification verifyWipe(const std::string& devicePath, WipeMethod method);

    // Device information
    std::string getDeviceType(const std::string& devicePath);
    uint64_t getDeviceCapacity(const std::string& devicePath);
    std::string getFileSystem(const std::string& devicePath);
    bool checkHPA(const std::string& devicePath);
    bool checkDCO(const std::string& devicePath);
    bool isSSDDevice(const std::string& devicePath);
    bool isRemovableDevice(const std::string& devicePath);
    bool supportsATASecureErase(const std::string& devicePath);

    // NIST compliance
    NISTCompliance checkNISTCompliance(const std::string& devicePath);

    // Cryptography
    void loadOrGenerateKeys();
    std::string signData(const std::string& data);
    bool verifySignature(const std::string& data, const std::string& signature);

    // Utility
    std::string generateCertificateId();
    std::string wipeMethodToString(WipeMethod method);
    std::string wipeStatusToString(WipeStatus status);

    // Member variables
    std::mt19937 rng;
    EVP_PKEY* privateKey;
    EVP_PKEY* publicKey;
};

} // namespace Shreddit

#endif // WIPE_ENGINE_H
