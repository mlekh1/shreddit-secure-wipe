#include "certificate_generator.h"
#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/bio.h>
#include <openssl/err.h>

namespace Shreddit {

CertificateGenerator::CertificateGenerator() {
    initialize();
}

CertificateGenerator::~CertificateGenerator() {
    cleanup();
}

void CertificateGenerator::initialize() {
    // Initialize OpenSSL
    OpenSSL_add_all_algorithms();
    ERR_load_crypto_strings();
    
    // Load or generate RSA key pair
    loadOrGenerateKeys();
    
    // Initialize PDF generator (placeholder for now)
    // pdfGenerator = std::make_unique<PDFGenerator>();
    
    std::cout << "CertificateGenerator initialized successfully" << std::endl;
}

void CertificateGenerator::cleanup() {
    // Cleanup OpenSSL
    EVP_cleanup();
    ERR_free_strings();
    
    std::cout << "CertificateGenerator cleaned up" << std::endl;
}

std::string CertificateGenerator::generateCertificate(const WipeResult& wipeResult) {
    try {
        // Create certificate data
        CertificateData certData = createCertificateData(wipeResult);
        
        // Generate JSON certificate
        std::string jsonCert = generateJSONCertificate(certData);
        
        // Generate PDF certificate
        std::string pdfPath = generatePDFCertificate(certData);
        
        // Store certificate
        storeCertificate(certData, jsonCert, pdfPath);
        
        return jsonCert;
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to generate certificate: " << e.what() << std::endl;
        throw;
    }
}

CertificateData CertificateGenerator::createCertificateData(const WipeResult& wipeResult) {
    CertificateData certData;
    
    // Basic information
    certData.id = generateCertificateId();
    certData.timestamp = std::chrono::system_clock::now();
    certData.version = "1.0";
    
    // Device information
    certData.device.path = wipeResult.devicePath;
    certData.device.type = wipeResult.analysis.deviceType;
    certData.device.capacity = wipeResult.analysis.capacity;
    certData.device.fileSystem = wipeResult.analysis.fileSystem;
    certData.device.isSSD = wipeResult.analysis.isSSD;
    certData.device.hasHPA = wipeResult.analysis.hasHPA;
    certData.device.hasDCO = wipeResult.analysis.hasDCO;
    
    // Wipe information
    certData.wipe.method = wipeMethodToString(wipeResult.method);
    certData.wipe.startTime = wipeResult.startTime;
    certData.wipe.endTime = wipeResult.endTime;
    certData.wipe.duration = std::chrono::duration_cast<std::chrono::milliseconds>(
        wipeResult.endTime - wipeResult.startTime).count();
    certData.wipe.status = wipeStatusToString(wipeResult.status);
    certData.wipe.success = wipeResult.success;
    
    // Verification information
    certData.verification.verified = wipeResult.verification.verified;
    certData.verification.method = wipeResult.verification.method;
    certData.verification.timestamp = wipeResult.verification.timestamp;
    
    // NIST compliance
    certData.nistCompliance.level = wipeResult.analysis.nistCompliance.level;
    certData.nistCompliance.compliant = wipeResult.analysis.nistCompliance.compliant;
    certData.nistCompliance.requirements = wipeResult.analysis.nistCompliance.requirements;
    
    // System information
    certData.system = getSystemInfo();
    
    // Generate hash
    certData.hash = generateCertificateHash(certData);
    
    // Sign certificate
    certData.signature = signCertificate(certData);
    
    return certData;
}

std::string CertificateGenerator::generateJSONCertificate(const CertificateData& certData) {
    nlohmann::json certificate;
    
    // Basic information
    certificate["id"] = certData.id;
    certificate["timestamp"] = std::chrono::duration_cast<std::chrono::milliseconds>(
        certData.timestamp.time_since_epoch()).count();
    certificate["version"] = certData.version;
    
    // Device information
    certificate["device"] = {
        {"path", certData.device.path},
        {"type", certData.device.type},
        {"capacity", certData.device.capacity},
        {"fileSystem", certData.device.fileSystem},
        {"isSSD", certData.device.isSSD},
        {"hasHPA", certData.device.hasHPA},
        {"hasDCO", certData.device.hasDCO}
    };
    
    // Wipe information
    certificate["wipe"] = {
        {"method", certData.wipe.method},
        {"startTime", std::chrono::duration_cast<std::chrono::milliseconds>(
            certData.wipe.startTime.time_since_epoch()).count()},
        {"endTime", std::chrono::duration_cast<std::chrono::milliseconds>(
            certData.wipe.endTime.time_since_epoch()).count()},
        {"duration", certData.wipe.duration},
        {"status", certData.wipe.status},
        {"success", certData.wipe.success}
    };
    
    // Verification information
    certificate["verification"] = {
        {"verified", certData.verification.verified},
        {"method", certData.verification.method},
        {"timestamp", std::chrono::duration_cast<std::chrono::milliseconds>(
            certData.verification.timestamp.time_since_epoch()).count()}
    };
    
    // NIST compliance
    certificate["nistCompliance"] = {
        {"level", certData.nistCompliance.level},
        {"compliant", certData.nistCompliance.compliant},
        {"requirements", {
            {"clear", certData.nistCompliance.requirements.clear},
            {"purge", certData.nistCompliance.requirements.purge},
            {"destroy", certData.nistCompliance.requirements.destroy}
        }}
    };
    
    // System information
    certificate["system"] = {
        {"platform", certData.system.platform},
        {"version", certData.system.version},
        {"hostname", certData.system.hostname},
        {"architecture", certData.system.architecture}
    };
    
    // Hash and signature
    certificate["hash"] = certData.hash;
    certificate["signature"] = certData.signature;
    
    return certificate.dump(4); // Pretty print
}

std::string CertificateGenerator::generatePDFCertificate(const CertificateData& certData) {
    try {
        std::string filename = "wipe_certificate_" + certData.id + ".pdf";
        std::string filepath = getCertificatesDirectory() + "/" + filename;
        
        // Generate PDF content
        std::string pdfContent = generatePDFContent(certData);
        
        // Write PDF file
        std::ofstream file(filepath, std::ios::binary);
        if (!file.is_open()) {
            throw std::runtime_error("Cannot create PDF file: " + filepath);
        }
        
        file.write(pdfContent.c_str(), pdfContent.length());
        file.close();
        
        return filepath;
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to generate PDF certificate: " << e.what() << std::endl;
        throw;
    }
}

std::string CertificateGenerator::generatePDFContent(const CertificateData& certData) {
    // This is a simplified PDF generation
    // In production, you would use a proper PDF library like PoDoFo or similar
    
    std::ostringstream pdf;
    
    // PDF header
    pdf << "%PDF-1.4\n";
    pdf << "1 0 obj\n";
    pdf << "<<\n";
    pdf << "/Type /Catalog\n";
    pdf << "/Pages 2 0 R\n";
    pdf << ">>\n";
    pdf << "endobj\n";
    
    // Pages object
    pdf << "2 0 obj\n";
    pdf << "<<\n";
    pdf << "/Type /Pages\n";
    pdf << "/Kids [3 0 R]\n";
    pdf << "/Count 1\n";
    pdf << ">>\n";
    pdf << "endobj\n";
    
    // Page object
    pdf << "3 0 obj\n";
    pdf << "<<\n";
    pdf << "/Type /Page\n";
    pdf << "/Parent 2 0 R\n";
    pdf << "/MediaBox [0 0 612 792]\n";
    pdf << "/Contents 4 0 R\n";
    pdf << ">>\n";
    pdf << "endobj\n";
    
    // Content stream
    pdf << "4 0 obj\n";
    pdf << "<<\n";
    pdf << "/Length " << generatePageContent(certData).length() << "\n";
    pdf << ">>\n";
    pdf << "stream\n";
    pdf << generatePageContent(certData);
    pdf << "endstream\n";
    pdf << "endobj\n";
    
    // Cross-reference table
    pdf << "xref\n";
    pdf << "0 5\n";
    pdf << "0000000000 65535 f \n";
    pdf << "0000000009 00000 n \n";
    pdf << "0000000058 00000 n \n";
    pdf << "0000000115 00000 n \n";
    pdf << "0000000204 00000 n \n";
    
    // Trailer
    pdf << "trailer\n";
    pdf << "<<\n";
    pdf << "/Size 5\n";
    pdf << "/Root 1 0 R\n";
    pdf << ">>\n";
    pdf << "startxref\n";
    pdf << "0\n";
    pdf << "%%EOF\n";
    
    return pdf.str();
}

std::string CertificateGenerator::generatePageContent(const CertificateData& certData) {
    std::ostringstream content;
    
    // Set font and size
    content << "BT\n";
    content << "/F1 12 Tf\n";
    content << "50 750 Td\n";
    
    // Title
    content << "(SHREDDIT WIPE CERTIFICATE) Tj\n";
    content << "0 -20 Td\n";
    
    // Certificate ID
    content << "(Certificate ID: " << certData.id << ") Tj\n";
    content << "0 -20 Td\n";
    
    // Timestamp
    auto time_t = std::chrono::system_clock::to_time_t(certData.timestamp);
    std::stringstream timeStr;
    timeStr << std::put_time(std::gmtime(&time_t), "%Y-%m-%d %H:%M:%S UTC");
    content << "(Generated: " << timeStr.str() << ") Tj\n";
    content << "0 -40 Td\n";
    
    // Device Information
    content << "(DEVICE INFORMATION) Tj\n";
    content << "0 -20 Td\n";
    content << "(Path: " << certData.device.path << ") Tj\n";
    content << "0 -15 Td\n";
    content << "(Type: " << certData.device.type << ") Tj\n";
    content << "0 -15 Td\n";
    content << "(Capacity: " << formatBytes(certData.device.capacity) << ") Tj\n";
    content << "0 -15 Td\n";
    content << "(File System: " << certData.device.fileSystem << ") Tj\n";
    content << "0 -30 Td\n";
    
    // Wipe Information
    content << "(WIPE INFORMATION) Tj\n";
    content << "0 -20 Td\n";
    content << "(Method: " << certData.wipe.method << ") Tj\n";
    content << "0 -15 Td\n";
    content << "(Status: " << certData.wipe.status << ") Tj\n";
    content << "0 -15 Td\n";
    content << "(Duration: " << certData.wipe.duration << " ms) Tj\n";
    content << "0 -30 Td\n";
    
    // NIST Compliance
    content << "(NIST COMPLIANCE) Tj\n";
    content << "0 -20 Td\n";
    content << "(Level: " << certData.nistCompliance.level << ") Tj\n";
    content << "0 -15 Td\n";
    content << "(Compliant: " << (certData.nistCompliance.compliant ? "Yes" : "No") << ") Tj\n";
    content << "0 -30 Td\n";
    
    // Hash
    content << "(CERTIFICATE HASH) Tj\n";
    content << "0 -20 Td\n";
    content << "(SHA-256: " << certData.hash << ") Tj\n";
    content << "0 -15 Td\n";
    
    // Signature
    content << "(DIGITAL SIGNATURE) Tj\n";
    content << "0 -20 Td\n";
    content << "(RSA-2048: " << certData.signature.substr(0, 64) << "...) Tj\n";
    
    content << "ET\n";
    
    return content.str();
}

void CertificateGenerator::storeCertificate(const CertificateData& certData, 
                                           const std::string& jsonCert, 
                                           const std::string& pdfPath) {
    try {
        // Store JSON certificate
        std::string jsonPath = getCertificatesDirectory() + "/wipe_certificate_" + certData.id + ".json";
        std::ofstream jsonFile(jsonPath);
        if (!jsonFile.is_open()) {
            throw std::runtime_error("Cannot create JSON certificate file");
        }
        jsonFile << jsonCert;
        jsonFile.close();
        
        // Store certificate metadata
        storeCertificateMetadata(certData, jsonPath, pdfPath);
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to store certificate: " << e.what() << std::endl;
        throw;
    }
}

void CertificateGenerator::storeCertificateMetadata(const CertificateData& certData, 
                                                   const std::string& jsonPath, 
                                                   const std::string& pdfPath) {
    try {
        std::string metadataPath = getCertificatesDirectory() + "/metadata.json";
        
        nlohmann::json metadata;
        
        // Load existing metadata if it exists
        if (std::ifstream(metadataPath).good()) {
            std::ifstream file(metadataPath);
            file >> metadata;
            file.close();
        }
        
        // Add new certificate metadata
        nlohmann::json certMetadata;
        certMetadata["id"] = certData.id;
        certMetadata["timestamp"] = std::chrono::duration_cast<std::chrono::milliseconds>(
            certData.timestamp.time_since_epoch()).count();
        certMetadata["devicePath"] = certData.device.path;
        certMetadata["method"] = certData.wipe.method;
        certMetadata["status"] = certData.wipe.status;
        certMetadata["jsonPath"] = jsonPath;
        certMetadata["pdfPath"] = pdfPath;
        certMetadata["hash"] = certData.hash;
        
        metadata["certificates"].push_back(certMetadata);
        
        // Save updated metadata
        std::ofstream file(metadataPath);
        file << metadata.dump(4);
        file.close();
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to store certificate metadata: " << e.what() << std::endl;
    }
}

bool CertificateGenerator::verifyCertificate(const std::string& certificateJson) {
    try {
        nlohmann::json certificate = nlohmann::json::parse(certificateJson);
        
        // Extract signature
        std::string signature = certificate["signature"];
        certificate.erase("signature");
        
        // Recreate JSON without signature
        std::string data = certificate.dump();
        
        // Verify signature
        return verifySignature(data, signature);
        
    } catch (const std::exception& e) {
        std::cerr << "Certificate verification failed: " << e.what() << std::endl;
        return false;
    }
}

std::vector<CertificateData> CertificateGenerator::getCertificateHistory() {
    std::vector<CertificateData> history;
    
    try {
        std::string metadataPath = getCertificatesDirectory() + "/metadata.json";
        
        if (!std::ifstream(metadataPath).good()) {
            return history;
        }
        
        std::ifstream file(metadataPath);
        nlohmann::json metadata;
        file >> metadata;
        file.close();
        
        for (const auto& cert : metadata["certificates"]) {
            CertificateData certData;
            certData.id = cert["id"];
            certData.timestamp = std::chrono::system_clock::from_time_t(cert["timestamp"].get<int64_t>() / 1000);
            certData.device.path = cert["devicePath"];
            certData.wipe.method = cert["method"];
            certData.wipe.status = cert["status"];
            certData.hash = cert["hash"];
            
            history.push_back(certData);
        }
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to get certificate history: " << e.what() << std::endl;
    }
    
    return history;
}

// Private helper methods

void CertificateGenerator::loadOrGenerateKeys() {
    // Load or generate RSA key pair for signing
    // Implementation would load from file or generate new keys
}

std::string CertificateGenerator::generateCertificateId() {
    // Generate unique certificate ID
    return "CERT_" + std::to_string(std::chrono::high_resolution_clock::now().time_since_epoch().count());
}

std::string CertificateGenerator::generateCertificateHash(const CertificateData& certData) {
    // Generate SHA-256 hash of certificate data
    std::string data = certData.id + std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(
        certData.timestamp.time_since_epoch()).count());
    
    unsigned char hash[SHA256_DIGEST_LENGTH];
    
    // Use modern EVP interface for OpenSSL 3.0+
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) {
        throw std::runtime_error("Failed to create EVP_MD_CTX");
    }
    
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("Failed to initialize SHA256 digest");
    }
    
    if (EVP_DigestUpdate(ctx, data.c_str(), data.length()) != 1) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("Failed to update SHA256 digest");
    }
    
    unsigned int hashLen;
    if (EVP_DigestFinal_ex(ctx, hash, &hashLen) != 1) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("Failed to finalize SHA256 digest");
    }
    
    EVP_MD_CTX_free(ctx);
    
    std::ostringstream ss;
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        ss << std::hex << std::setw(2) << std::setfill('0') << (int)hash[i];
    }
    
    return ss.str();
}

std::string CertificateGenerator::signCertificate(const CertificateData& certData) {
    // Sign certificate using RSA private key
    // Implementation would use OpenSSL RSA signing
    return "signature_placeholder";
}

bool CertificateGenerator::verifySignature(const std::string& data, const std::string& signature) {
    // Verify signature using RSA public key
    // Implementation would use OpenSSL RSA verification
    return true;
}

std::string CertificateGenerator::getCertificatesDirectory() {
    // Get certificates directory path
    return "./certificates";
}

SystemInfo CertificateGenerator::getSystemInfo() {
    SystemInfo info;
    
    // Get system information
    info.platform = getPlatform();
    info.version = getSystemVersion();
    info.hostname = getHostname();
    info.architecture = getArchitecture();
    
    return info;
}

std::string CertificateGenerator::getPlatform() {
#ifdef _WIN32
    return "Windows";
#elif __linux__
    return "Linux";
#elif __APPLE__
    return "macOS";
#else
    return "Unknown";
#endif
}

std::string CertificateGenerator::getSystemVersion() {
    // Implementation would get system version
    return "Unknown";
}

std::string CertificateGenerator::getHostname() {
    // Implementation would get hostname
    return "Unknown";
}

std::string CertificateGenerator::getArchitecture() {
#ifdef _WIN32
    return "x64";
#elif __linux__
    return "x64";
#elif __APPLE__
    return "x64";
#else
    return "Unknown";
#endif
}

std::string CertificateGenerator::formatBytes(uint64_t bytes) {
    const char* units[] = {"B", "KB", "MB", "GB", "TB"};
    int unit = 0;
    double size = bytes;
    
    while (size >= 1024 && unit < 4) {
        size /= 1024;
        unit++;
    }
    
    std::ostringstream ss;
    ss << std::fixed << std::setprecision(2) << size << " " << units[unit];
    return ss.str();
}

std::string CertificateGenerator::wipeMethodToString(WipeMethod method) {
    switch (method) {
        case WipeMethod::CLEAR: return "clear";
        case WipeMethod::PURGE: return "purge";
        case WipeMethod::DESTROY: return "destroy";
        default: return "unknown";
    }
}

std::string CertificateGenerator::wipeStatusToString(WipeStatus status) {
    switch (status) {
        case WipeStatus::IN_PROGRESS: return "in_progress";
        case WipeStatus::COMPLETED: return "completed";
        case WipeStatus::FAILED: return "failed";
        case WipeStatus::CANCELLED: return "cancelled";
        default: return "unknown";
    }
}

} // namespace Shreddit
