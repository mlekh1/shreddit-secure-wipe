#pragma once

#include <string>
#include <vector>
#include <chrono>
#include <memory>
#include <nlohmann/json.hpp>
#include "wipe_engine.h"

namespace Shreddit {

// Forward declarations
// class PDFGenerator; // Not currently implemented

// Enums are now defined in wipe_engine.h

// Data structures
struct DeviceInfo {
    std::string path;
    std::string type;
    uint64_t capacity;
    std::string fileSystem;
    bool isSSD;
    bool hasHPA;
    bool hasDCO;
};

struct WipeInfo {
    std::string method;
    std::chrono::system_clock::time_point startTime;
    std::chrono::system_clock::time_point endTime;
    uint64_t duration;
    std::string status;
    bool success;
};

struct VerificationInfo {
    bool verified;
    std::string method;
    std::chrono::system_clock::time_point timestamp;
};

// NISTCompliance is now defined in wipe_engine.h

struct SystemInfo {
    std::string platform;
    std::string version;
    std::string hostname;
    std::string architecture;
};

struct CertificateData {
    std::string id;
    std::chrono::system_clock::time_point timestamp;
    std::string version;
    DeviceInfo device;
    WipeInfo wipe;
    VerificationInfo verification;
    NISTCompliance nistCompliance;
    SystemInfo system;
    std::string hash;
    std::string signature;
};

// Main CertificateGenerator class
class CertificateGenerator {
public:
    CertificateGenerator();
    ~CertificateGenerator();

    std::string generateCertificate(const WipeResult& wipeResult);
    bool verifyCertificate(const std::string& certificateJson);
    std::vector<CertificateData> getCertificateHistory();

private:
    void initialize();
    void cleanup();
    
    CertificateData createCertificateData(const WipeResult& wipeResult);
    std::string generateJSONCertificate(const CertificateData& certData);
    std::string generatePDFCertificate(const CertificateData& certData);
    std::string generatePDFContent(const CertificateData& certData);
    std::string generatePageContent(const CertificateData& certData);
    
    void storeCertificate(const CertificateData& certData, 
                         const std::string& jsonCert, 
                         const std::string& pdfPath);
    void storeCertificateMetadata(const CertificateData& certData, 
                                 const std::string& jsonPath, 
                                 const std::string& pdfPath);
    
    void loadOrGenerateKeys();
    std::string generateCertificateId();
    std::string generateCertificateHash(const CertificateData& certData);
    std::string signCertificate(const CertificateData& certData);
    bool verifySignature(const std::string& data, const std::string& signature);
    
    std::string getCertificatesDirectory();
    SystemInfo getSystemInfo();
    std::string getPlatform();
    std::string getSystemVersion();
    std::string getHostname();
    std::string getArchitecture();
    std::string formatBytes(uint64_t bytes);
    
    static std::string wipeMethodToString(WipeMethod method);
    static std::string wipeStatusToString(WipeStatus status);

private:
    // std::unique_ptr<PDFGenerator> pdfGenerator; // Not currently implemented
    // Add other private members as needed
};

} // namespace Shreddit
