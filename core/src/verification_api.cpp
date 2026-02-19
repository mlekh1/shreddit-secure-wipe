#include "verification_api.h"
#include <iostream>
#include <fstream>
#include <sstream>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/err.h>

namespace Shreddit {

VerificationAPI::VerificationAPI() {
    initialize();
}

VerificationAPI::~VerificationAPI() {
    cleanup();
}

void VerificationAPI::initialize() {
    // Initialize OpenSSL
    OpenSSL_add_all_algorithms();
    ERR_load_crypto_strings();
    
    // Load public key for verification
    loadPublicKey();
    
    // Initialize database
    initializeDatabase();
    
    std::cout << "VerificationAPI initialized successfully" << std::endl;
}

void VerificationAPI::cleanup() {
    // Cleanup OpenSSL
    EVP_cleanup();
    ERR_free_strings();
    
    std::cout << "VerificationAPI cleaned up" << std::endl;
}

VerificationResult VerificationAPI::verifyCertificate(const std::string& certificateJson) {
    VerificationResult result;
    result.verified = false;
    result.timestamp = std::chrono::system_clock::now();
    
    try {
        // Parse certificate
        nlohmann::json certificate = nlohmann::json::parse(certificateJson);
        
        // Extract signature
        std::string signature = certificate["signature"];
        certificate.erase("signature");
        
        // Recreate JSON without signature
        std::string data = certificate.dump();
        
        // Verify signature
        bool signatureValid = verifySignature(data, signature);
        
        if (!signatureValid) {
            result.error = "Invalid digital signature";
            return result;
        }
        
        // Verify certificate structure
        bool structureValid = verifyCertificateStructure(certificate);
        
        if (!structureValid) {
            result.error = "Invalid certificate structure";
            return result;
        }
        
        // Verify NIST compliance
        bool nistCompliant = verifyNISTCompliance(certificate);
        
        if (!nistCompliant) {
            result.error = "Certificate does not meet NIST compliance requirements";
            return result;
        }
        
        // Verify device information
        bool deviceValid = verifyDeviceInformation(certificate);
        
        if (!deviceValid) {
            result.error = "Invalid device information";
            return result;
        }
        
        // Verify wipe process
        bool wipeValid = verifyWipeProcess(certificate);
        
        if (!wipeValid) {
            result.error = "Invalid wipe process";
            return result;
        }
        
        // All verifications passed
        result.verified = true;
        result.certificateId = certificate["id"];
        result.devicePath = certificate["device"]["path"];
        result.wipeMethod = certificate["wipe"]["method"];
        result.nistLevel = certificate["nistCompliance"]["level"];
        result.compliant = certificate["nistCompliance"]["compliant"];
        
        // Store verification record
        storeVerificationRecord(result, certificate);
        
    } catch (const std::exception& e) {
        result.error = "Verification failed: " + std::string(e.what());
    }
    
    return result;
}

VerificationResult VerificationAPI::verifyCertificateFromFile(const std::string& filePath) {
    VerificationResult result;
    result.verified = false;
    result.timestamp = std::chrono::system_clock::now();
    
    try {
        // Read certificate file
        std::ifstream file(filePath);
        if (!file.is_open()) {
            result.error = "Cannot open certificate file: " + filePath;
            return result;
        }
        
        std::stringstream buffer;
        buffer << file.rdbuf();
        file.close();
        
        std::string certificateJson = buffer.str();
        
        // Verify certificate
        result = verifyCertificate(certificateJson);
        
    } catch (const std::exception& e) {
        result.error = "Failed to read certificate file: " + std::string(e.what());
    }
    
    return result;
}

std::vector<VerificationRecord> VerificationAPI::getVerificationHistory() {
    std::vector<VerificationRecord> history;
    
    try {
        // Query database for verification history
        std::string query = "SELECT * FROM verifications ORDER BY timestamp DESC";
        // Execute query and populate history
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to get verification history: " << e.what() << std::endl;
    }
    
    return history;
}

VerificationStatistics VerificationAPI::getVerificationStatistics() {
    VerificationStatistics stats;
    
    try {
        // Query database for statistics
        std::string query = "SELECT COUNT(*) as total, "
                           "SUM(CASE WHEN verified = 1 THEN 1 ELSE 0 END) as verified, "
                           "SUM(CASE WHEN verified = 0 THEN 1 ELSE 0 END) as failed "
                           "FROM verifications";
        // Execute query and populate stats
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to get verification statistics: " << e.what() << std::endl;
    }
    
    return stats;
}

bool VerificationAPI::verifySignature(const std::string& data, const std::string& signature) {
    try {
        // Convert signature from base64
        std::string signatureData = base64Decode(signature);
        
        // Create EVP context
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        if (!ctx) {
            return false;
        }
        
        // Initialize verification
        if (EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, publicKey) != 1) {
            EVP_MD_CTX_free(ctx);
            return false;
        }
        
        // Update with data
        if (EVP_DigestVerifyUpdate(ctx, data.c_str(), data.length()) != 1) {
            EVP_MD_CTX_free(ctx);
            return false;
        }
        
        // Verify signature
        int result = EVP_DigestVerifyFinal(ctx, 
                                         reinterpret_cast<const unsigned char*>(signatureData.c_str()),
                                         signatureData.length());
        
        EVP_MD_CTX_free(ctx);
        
        return result == 1;
        
    } catch (const std::exception& e) {
        std::cerr << "Signature verification failed: " << e.what() << std::endl;
        return false;
    }
}

bool VerificationAPI::verifyCertificateStructure(const nlohmann::json& certificate) {
    try {
        // Check required fields
        if (!certificate.contains("id") || !certificate.contains("timestamp") || 
            !certificate.contains("device") || !certificate.contains("wipe") ||
            !certificate.contains("verification") || !certificate.contains("nistCompliance") ||
            !certificate.contains("system") || !certificate.contains("hash")) {
            return false;
        }
        
        // Check device information
        const auto& device = certificate["device"];
        if (!device.contains("path") || !device.contains("type") || 
            !device.contains("capacity") || !device.contains("fileSystem")) {
            return false;
        }
        
        // Check wipe information
        const auto& wipe = certificate["wipe"];
        if (!wipe.contains("method") || !wipe.contains("startTime") || 
            !wipe.contains("endTime") || !wipe.contains("status")) {
            return false;
        }
        
        // Check verification information
        const auto& verification = certificate["verification"];
        if (!verification.contains("verified") || !verification.contains("method") ||
            !verification.contains("timestamp")) {
            return false;
        }
        
        // Check NIST compliance
        const auto& nist = certificate["nistCompliance"];
        if (!nist.contains("level") || !nist.contains("compliant")) {
            return false;
        }
        
        // Check system information
        const auto& system = certificate["system"];
        if (!system.contains("platform") || !system.contains("version") ||
            !system.contains("hostname") || !system.contains("architecture")) {
            return false;
        }
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "Certificate structure verification failed: " << e.what() << std::endl;
        return false;
    }
}

bool VerificationAPI::verifyNISTCompliance(const nlohmann::json& certificate) {
    try {
        const auto& nist = certificate["nistCompliance"];
        
        // Check if certificate claims NIST compliance
        if (!nist["compliant"].get<bool>()) {
            return false;
        }
        
        // Check NIST level
        std::string level = nist["level"].get<std::string>();
        if (level != "Level 1" && level != "Level 2" && level != "Level 3") {
            return false;
        }
        
        // Check requirements
        if (nist.contains("requirements")) {
            const auto& requirements = nist["requirements"];
            
            // At least one sanitization method must be supported
            if (!requirements.contains("clear") && !requirements.contains("purge") && 
                !requirements.contains("destroy")) {
                return false;
            }
        }
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "NIST compliance verification failed: " << e.what() << std::endl;
        return false;
    }
}

bool VerificationAPI::verifyDeviceInformation(const nlohmann::json& certificate) {
    try {
        const auto& device = certificate["device"];
        
        // Check device path
        std::string path = device["path"].get<std::string>();
        if (path.empty()) {
            return false;
        }
        
        // Check device type
        std::string type = device["type"].get<std::string>();
        if (type.empty()) {
            return false;
        }
        
        // Check capacity
        uint64_t capacity = device["capacity"].get<uint64_t>();
        if (capacity == 0) {
            return false;
        }
        
        // Check file system
        std::string fileSystem = device["fileSystem"].get<std::string>();
        if (fileSystem.empty()) {
            return false;
        }
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "Device information verification failed: " << e.what() << std::endl;
        return false;
    }
}

bool VerificationAPI::verifyWipeProcess(const nlohmann::json& certificate) {
    try {
        const auto& wipe = certificate["wipe"];
        
        // Check wipe method
        std::string method = wipe["method"].get<std::string>();
        if (method != "clear" && method != "purge" && method != "destroy") {
            return false;
        }
        
        // Check status
        std::string status = wipe["status"].get<std::string>();
        if (status != "completed") {
            return false;
        }
        
        // Check success
        bool success = wipe["success"].get<bool>();
        if (!success) {
            return false;
        }
        
        // Check timestamps
        uint64_t startTime = wipe["startTime"].get<uint64_t>();
        uint64_t endTime = wipe["endTime"].get<uint64_t>();
        
        if (startTime >= endTime) {
            return false;
        }
        
        // Check duration
        uint64_t duration = wipe["duration"].get<uint64_t>();
        if (duration == 0) {
            return false;
        }
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "Wipe process verification failed: " << e.what() << std::endl;
        return false;
    }
}

void VerificationAPI::storeVerificationRecord(const VerificationResult& result, 
                                            const nlohmann::json& certificate) {
    try {
        // Create verification record
        VerificationRecord record;
        record.id = generateVerificationId();
        record.certificateId = result.certificateId;
        record.verified = result.verified;
        record.timestamp = result.timestamp;
        record.devicePath = result.devicePath;
        record.wipeMethod = result.wipeMethod;
        record.nistLevel = result.nistLevel;
        record.compliant = result.compliant;
        record.error = result.error;
        
        // Store in database
        storeVerificationInDatabase(record);
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to store verification record: " << e.what() << std::endl;
    }
}

void VerificationAPI::loadPublicKey() {
    try {
        // Load public key from file
        std::string keyPath = getPublicKeyPath();
        
        std::ifstream keyFile(keyPath);
        if (!keyFile.is_open()) {
            throw std::runtime_error("Cannot open public key file: " + keyPath);
        }
        
        std::stringstream buffer;
        buffer << keyFile.rdbuf();
        keyFile.close();
        
        std::string keyPem = buffer.str();
        
        // Parse PEM key
        BIO* bio = BIO_new_mem_buf(keyPem.c_str(), keyPem.length());
        if (!bio) {
            throw std::runtime_error("Cannot create BIO for public key");
        }
        
        publicKey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
        BIO_free(bio);
        
        if (!publicKey) {
            throw std::runtime_error("Cannot parse public key");
        }
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to load public key: " << e.what() << std::endl;
        throw;
    }
}

void VerificationAPI::initializeDatabase() {
    try {
        // Initialize SQLite database
        std::string dbPath = getDatabasePath();
        
        // Create database connection
        // In production, you would use a proper database library
        
        // Create tables
        createVerificationTable();
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to initialize database: " << e.what() << std::endl;
        throw;
    }
}

void VerificationAPI::createVerificationTable() {
    // Create verification table
    std::string createTableSQL = R"(
        CREATE TABLE IF NOT EXISTS verifications (
            id TEXT PRIMARY KEY,
            certificate_id TEXT NOT NULL,
            verified INTEGER NOT NULL,
            timestamp INTEGER NOT NULL,
            device_path TEXT NOT NULL,
            wipe_method TEXT NOT NULL,
            nist_level TEXT NOT NULL,
            compliant INTEGER NOT NULL,
            error TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    )";
    
    // Execute SQL
    // In production, you would use a proper database library
}

void VerificationAPI::storeVerificationInDatabase(const VerificationRecord& record) {
    try {
        // Insert verification record into database
        std::string insertSQL = R"(
            INSERT INTO verifications (
                id, certificate_id, verified, timestamp, device_path, 
                wipe_method, nist_level, compliant, error
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        )";
        
        // Execute SQL with parameters
        // In production, you would use a proper database library
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to store verification in database: " << e.what() << std::endl;
    }
}

std::string VerificationAPI::generateVerificationId() {
    // Generate unique verification ID
    return "VERIFY_" + std::to_string(std::chrono::high_resolution_clock::now().time_since_epoch().count());
}

std::string VerificationAPI::getPublicKeyPath() {
    // Get public key file path
    return "./keys/public.pem";
}

std::string VerificationAPI::getDatabasePath() {
    // Get database file path
    return "./verification.db";
}

std::string VerificationAPI::base64Decode(const std::string& encoded) {
    // Base64 decode implementation
    // This is a simplified implementation
    // In production, you would use a proper base64 library
    
    const std::string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string decoded;
    
    int val = 0, valb = -8;
    for (char c : encoded) {
        if (chars.find(c) == std::string::npos) break;
        val = (val << 6) + chars.find(c);
        valb += 6;
        if (valb >= 0) {
            decoded.push_back(char((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    
    return decoded;
}

} // namespace Shreddit
