#pragma once

#include <string>
#include <vector>
#include <chrono>
#include <memory>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>

namespace Shreddit {

// Forward declarations
struct VerificationResult;
struct VerificationRecord;
struct VerificationStatistics;

// Main VerificationAPI class
class VerificationAPI {
public:
    VerificationAPI();
    ~VerificationAPI();

    VerificationResult verifyCertificate(const std::string& certificateJson);
    VerificationResult verifyCertificateFromFile(const std::string& filePath);
    std::vector<VerificationRecord> getVerificationHistory();
    VerificationStatistics getVerificationStatistics();

private:
    void initialize();
    void cleanup();
    
    bool verifySignature(const std::string& data, const std::string& signature);
    bool verifyCertificateStructure(const nlohmann::json& certificate);
    bool verifyNISTCompliance(const nlohmann::json& certificate);
    bool verifyDeviceInformation(const nlohmann::json& certificate);
    bool verifyWipeProcess(const nlohmann::json& certificate);
    
    void storeVerificationRecord(const VerificationResult& result, const nlohmann::json& certificate);
    
    void loadPublicKey();
    void initializeDatabase();
    void createVerificationTable();
    void storeVerificationInDatabase(const VerificationRecord& record);
    
    std::string generateVerificationId();
    std::string getPublicKeyPath();
    std::string getDatabasePath();
    std::string base64Decode(const std::string& encoded);

private:
    EVP_PKEY* publicKey = nullptr;
};

// VerificationResult structure
struct VerificationResult {
    bool verified = false;
    std::string certificateId;
    std::string devicePath;
    std::string wipeMethod;
    std::string nistLevel;
    bool compliant = false;
    std::string error;
    std::chrono::system_clock::time_point timestamp;
};

// VerificationRecord structure
struct VerificationRecord {
    std::string id;
    std::string certificateId;
    bool verified;
    std::chrono::system_clock::time_point timestamp;
    std::string devicePath;
    std::string wipeMethod;
    std::string nistLevel;
    bool compliant;
    std::string error;
};

// VerificationStatistics structure
struct VerificationStatistics {
    int totalVerifications = 0;
    int verifiedCount = 0;
    int failedCount = 0;
    double successRate = 0.0;
    std::chrono::system_clock::time_point lastVerification;
};

} // namespace Shreddit
