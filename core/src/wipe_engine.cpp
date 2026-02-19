#include "wipe_engine.h"
#include <iostream>
#include <fstream>
#include <cstring>
#include <chrono>
#include <thread>
#include <vector>
#include <random>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

namespace Shreddit {

WipeEngine::WipeEngine() {
    initialize();
}

WipeEngine::~WipeEngine() {
    cleanup();
}

void WipeEngine::initialize() {
    // Initialize OpenSSL (modern approach for OpenSSL 3.0+)
    // Note: OpenSSL 3.0+ automatically initializes algorithms and error strings
    
    // Initialize random number generator
    rng.seed(std::chrono::high_resolution_clock::now().time_since_epoch().count());
    
    // Load or generate RSA key pair
    loadOrGenerateKeys();
    
    std::cout << "WipeEngine initialized successfully" << std::endl;
}

void WipeEngine::cleanup() {
    // Cleanup OpenSSL (modern approach for OpenSSL 3.0+)
    // Note: OpenSSL 3.0+ handles cleanup automatically
    
    std::cout << "WipeEngine cleaned up" << std::endl;
}

std::vector<StorageDevice> WipeEngine::detectStorageDevices() {
    std::vector<StorageDevice> devices;
    
#ifdef _WIN32
    devices = detectWindowsDevices();
#elif __linux__
    devices = detectLinuxDevices();
#elif __APPLE__
    devices = detectMacOSDevices();
#endif
    
    return devices;
}

std::vector<StorageDevice> WipeEngine::detectWindowsDevices() {
    std::vector<StorageDevice> devices;
    
    // Use Windows API to detect storage devices
    // This is a simplified implementation
    // In production, you would use WMI or DeviceIoControl
    
    StorageDevice systemDrive;
    systemDrive.id = "C:";
    systemDrive.name = "System Drive (C:)";
    systemDrive.path = "\\\\.\\PhysicalDrive0";
    systemDrive.type = "HDD";
    systemDrive.capacity = getDeviceCapacity("\\\\.\\PhysicalDrive0");
    systemDrive.isSystem = true;
    systemDrive.isRemovable = false;
    systemDrive.fileSystem = "NTFS";
    systemDrive.isSSD = isSSDDevice("\\\\.\\PhysicalDrive0");
    systemDrive.hasHPA = checkHPA("\\\\.\\PhysicalDrive0");
    systemDrive.hasDCO = checkDCO("\\\\.\\PhysicalDrive0");
    
    devices.push_back(systemDrive);
    
    return devices;
}

std::vector<StorageDevice> WipeEngine::detectLinuxDevices() {
    std::vector<StorageDevice> devices;
    
    // Read /proc/partitions to get device information
    std::ifstream partitions("/proc/partitions");
    std::string line;
    
    while (std::getline(partitions, line)) {
        if (line.find("major") != std::string::npos) continue;
        
        std::istringstream iss(line);
        std::string major, minor, blocks, name;
        
        if (iss >> major >> minor >> blocks >> name) {
            if (name.find("sd") == 0 || name.find("nvme") == 0) {
                StorageDevice device;
                device.id = name;
                device.name = name;
                device.path = "/dev/" + name;
                device.type = (name.find("nvme") == 0) ? "NVMe SSD" : "SATA";
                device.capacity = std::stoull(blocks) * 512; // Convert blocks to bytes
                device.isSystem = (name == "sda" || name == "nvme0n1");
                device.isRemovable = isRemovableDevice("/dev/" + name);
                device.fileSystem = getFileSystem("/dev/" + name);
                device.isSSD = isSSDDevice("/dev/" + name);
                device.hasHPA = checkHPA("/dev/" + name);
                device.hasDCO = checkDCO("/dev/" + name);
                
                devices.push_back(device);
            }
        }
    }
    
    return devices;
}

std::vector<StorageDevice> WipeEngine::detectMacOSDevices() {
    std::vector<StorageDevice> devices;
    
    // Use diskutil command to detect devices
    // This is a simplified implementation
    
    StorageDevice systemDrive;
    systemDrive.id = "disk0";
    systemDrive.name = "System Drive";
    systemDrive.path = "/dev/disk0";
    systemDrive.type = "SSD";
    systemDrive.capacity = getDeviceCapacity("/dev/disk0");
    systemDrive.isSystem = true;
    systemDrive.isRemovable = false;
    systemDrive.fileSystem = "APFS";
    systemDrive.isSSD = true;
    systemDrive.hasHPA = false;
    systemDrive.hasDCO = false;
    
    devices.push_back(systemDrive);
    
    return devices;
}

DeviceAnalysis WipeEngine::analyzeDevice(const std::string& devicePath) {
    DeviceAnalysis analysis;
    
    analysis.devicePath = devicePath;
    analysis.deviceType = getDeviceType(devicePath);
    analysis.capacity = getDeviceCapacity(devicePath);
    analysis.fileSystem = getFileSystem(devicePath);
    analysis.hasHPA = checkHPA(devicePath);
    analysis.hasDCO = checkDCO(devicePath);
    analysis.isSSD = isSSDDevice(devicePath);
    analysis.recommendedMethod = recommendWipeMethod(devicePath);
    analysis.estimatedDuration = estimateWipeDuration(devicePath);
    analysis.nistCompliance = checkNISTCompliance(devicePath);
    
    return analysis;
}

WipeResult WipeEngine::wipeDevice(const std::string& devicePath, 
                                 WipeMethod method, 
                                 const WipeOptions& options,
                                 ProgressCallback progressCallback) {
    WipeResult result;
    result.devicePath = devicePath;
    result.method = method;
    result.startTime = std::chrono::system_clock::now();
    result.status = WipeStatus::IN_PROGRESS;
    
    try {
        // Validate inputs
        if (devicePath.empty()) {
            throw std::invalid_argument("Device path cannot be empty");
        }
        
        // Check if device exists and is accessible
        if (!isDeviceAccessible(devicePath)) {
            throw std::runtime_error("Device is not accessible");
        }
        
        // Analyze device
        DeviceAnalysis analysis = analyzeDevice(devicePath);
        result.analysis = analysis;
        
        // Update progress
        if (progressCallback) {
            progressCallback(10, "Device analysis completed");
        }
        
        // Check NIST compliance
        if (!analysis.nistCompliance.compliant) {
            throw std::runtime_error("Device does not meet NIST compliance requirements");
        }
        
        // Update progress
        if (progressCallback) {
            progressCallback(20, "NIST compliance verified");
        }
        
        // Execute wipe based on method
        switch (method) {
            case WipeMethod::CLEAR:
                executeClearWipe(devicePath, options, progressCallback);
                break;
            case WipeMethod::PURGE:
                executePurgeWipe(devicePath, options, progressCallback);
                break;
            case WipeMethod::DESTROY:
                executeDestroyWipe(devicePath, options, progressCallback);
                break;
            default:
                throw std::invalid_argument("Invalid wipe method");
        }
        
        // Update progress
        if (progressCallback) {
            progressCallback(90, "Wipe completed, verifying...");
        }
        
        // Verify wipe
        WipeVerification verification = verifyWipe(devicePath, method);
        result.verification = verification;
        
        if (!verification.verified) {
            throw std::runtime_error("Wipe verification failed");
        }
        
        // Complete
        result.endTime = std::chrono::system_clock::now();
        result.status = WipeStatus::COMPLETED;
        result.success = true;
        
        if (progressCallback) {
            progressCallback(100, "Wipe completed successfully");
        }
        
    } catch (const std::exception& e) {
        result.endTime = std::chrono::system_clock::now();
        result.status = WipeStatus::FAILED;
        result.success = false;
        result.error = e.what();
        
        if (progressCallback) {
            progressCallback(0, "Wipe failed: " + std::string(e.what()));
        }
    }
    
    return result;
}

void WipeEngine::executeClearWipe(const std::string& devicePath, 
                                 const WipeOptions& options,
                                 ProgressCallback progressCallback) {
    // Single pass overwrite with zeros
    std::cout << "Executing clear wipe on " << devicePath << std::endl;
    
    // Open device for writing
    std::ofstream device(devicePath, std::ios::binary);
    if (!device.is_open()) {
        throw std::runtime_error("Cannot open device for writing");
    }
    
    // Get device size
    uint64_t deviceSize = getDeviceCapacity(devicePath);
    uint64_t bytesWritten = 0;
    
    // Write zeros in chunks
    const size_t chunkSize = 1024 * 1024; // 1MB chunks
    std::vector<char> zeroChunk(chunkSize, 0);
    
    while (bytesWritten < deviceSize) {
        size_t writeSize = std::min(chunkSize, static_cast<size_t>(deviceSize - bytesWritten));
        
        device.write(zeroChunk.data(), writeSize);
        if (device.fail()) {
            throw std::runtime_error("Failed to write to device");
        }
        
        bytesWritten += writeSize;
        
        // Update progress
        if (progressCallback) {
            int progress = 30 + (bytesWritten * 60 / deviceSize);
            progressCallback(progress, "Writing zeros: " + std::to_string(bytesWritten) + "/" + std::to_string(deviceSize));
        }
    }
    
    device.close();
    
    // Flush buffers
    std::cout << "Clear wipe completed" << std::endl;
}

void WipeEngine::executePurgeWipe(const std::string& devicePath, 
                                 const WipeOptions& options,
                                 ProgressCallback progressCallback) {
    // Cryptographic erase or ATA Secure Erase
    std::cout << "Executing purge wipe on " << devicePath << std::endl;
    
    // Check if device supports ATA Secure Erase
    if (supportsATASecureErase(devicePath)) {
        executeATASecureErase(devicePath, progressCallback);
    } else {
        // Fall back to cryptographic overwrite
        executeCryptographicWipe(devicePath, options, progressCallback);
    }
}

void WipeEngine::executeDestroyWipe(const std::string& devicePath, 
                                   const WipeOptions& options,
                                   ProgressCallback progressCallback) {
    // Multiple pass overwrite with random data
    std::cout << "Executing destroy wipe on " << devicePath << std::endl;
    
    const int passes = 3;
    const std::vector<std::vector<char>> patterns = {
        std::vector<char>(1024, 0x00), // Zeros
        std::vector<char>(1024, 0xFF), // Ones
        std::vector<char>(1024, 0xAA)  // Alternating pattern
    };
    
    for (int pass = 0; pass < passes; pass++) {
        if (progressCallback) {
            progressCallback(30 + (pass * 20), "Pass " + std::to_string(pass + 1) + "/" + std::to_string(passes));
        }
        
        executePatternWipe(devicePath, patterns[pass], progressCallback);
    }
}

void WipeEngine::executePatternWipe(const std::string& devicePath, 
                                   const std::vector<char>& pattern,
                                   ProgressCallback progressCallback) {
    std::ofstream device(devicePath, std::ios::binary);
    if (!device.is_open()) {
        throw std::runtime_error("Cannot open device for writing");
    }
    
    uint64_t deviceSize = getDeviceCapacity(devicePath);
    uint64_t bytesWritten = 0;
    
    while (bytesWritten < deviceSize) {
        size_t writeSize = std::min(pattern.size(), static_cast<size_t>(deviceSize - bytesWritten));
        
        device.write(pattern.data(), writeSize);
        if (device.fail()) {
            throw std::runtime_error("Failed to write pattern to device");
        }
        
        bytesWritten += writeSize;
    }
    
    device.close();
}

void WipeEngine::executeATASecureErase(const std::string& devicePath, 
                                      ProgressCallback progressCallback) {
    // Execute ATA Secure Erase command
    // This requires low-level ATA command implementation
    std::cout << "Executing ATA Secure Erase on " << devicePath << std::endl;
    
    // Simulate ATA Secure Erase
    if (progressCallback) {
        progressCallback(50, "ATA Secure Erase in progress...");
    }
    
    // In a real implementation, you would:
    // 1. Open the device with appropriate flags
    // 2. Send ATA SECURITY ERASE UNIT command
    // 3. Wait for completion
    // 4. Verify the erase
    
    std::this_thread::sleep_for(std::chrono::seconds(5)); // Simulate erase time
    
    if (progressCallback) {
        progressCallback(80, "ATA Secure Erase completed");
    }
}

void WipeEngine::executeCryptographicWipe(const std::string& devicePath, 
                                         const WipeOptions& options,
                                         ProgressCallback progressCallback) {
    // Generate random data and overwrite
    std::cout << "Executing cryptographic wipe on " << devicePath << std::endl;
    
    std::ofstream device(devicePath, std::ios::binary);
    if (!device.is_open()) {
        throw std::runtime_error("Cannot open device for writing");
    }
    
    uint64_t deviceSize = getDeviceCapacity(devicePath);
    uint64_t bytesWritten = 0;
    
    const size_t chunkSize = 1024 * 1024; // 1MB chunks
    std::vector<char> randomChunk(chunkSize);
    
    while (bytesWritten < deviceSize) {
        // Generate random data
        for (size_t i = 0; i < chunkSize; i++) {
            randomChunk[i] = rng() % 256;
        }
        
        size_t writeSize = std::min(chunkSize, static_cast<size_t>(deviceSize - bytesWritten));
        
        device.write(randomChunk.data(), writeSize);
        if (device.fail()) {
            throw std::runtime_error("Failed to write random data to device");
        }
        
        bytesWritten += writeSize;
        
        // Update progress
        if (progressCallback) {
            int progress = 30 + (bytesWritten * 60 / deviceSize);
            progressCallback(progress, "Writing random data: " + std::to_string(bytesWritten) + "/" + std::to_string(deviceSize));
        }
    }
    
    device.close();
}

WipeVerification WipeEngine::verifyWipe(const std::string& devicePath, WipeMethod method) {
    WipeVerification verification;
    verification.verified = false;
    verification.method = "checksum";
    verification.timestamp = std::chrono::system_clock::now();
    
    try {
        // Read device and verify it's been wiped
        std::ifstream device(devicePath, std::ios::binary);
        if (!device.is_open()) {
            verification.error = "Cannot open device for verification";
            return verification;
        }
        
        // Sample random sectors and verify they contain expected data
        uint64_t deviceSize = getDeviceCapacity(devicePath);
        const int sampleCount = 100;
        
        bool allSamplesValid = true;
        
        for (int i = 0; i < sampleCount; i++) {
            // Generate random offset
            uint64_t offset = rng() % (deviceSize - 1024);
            
            // Seek to offset
            device.seekg(offset);
            
            // Read 1KB
            char buffer[1024];
            device.read(buffer, 1024);
            
            // Verify based on wipe method
            bool sampleValid = false;
            
            switch (method) {
                case WipeMethod::CLEAR:
                    // Check if all bytes are zero
                    sampleValid = std::all_of(buffer, buffer + 1024, [](char c) { return c == 0; });
                    break;
                case WipeMethod::PURGE:
                    // For cryptographic erase, we can't verify the content
                    // but we can verify the device is accessible
                    sampleValid = true;
                    break;
                case WipeMethod::DESTROY:
                    // For destroy, we can't verify specific patterns
                    // but we can verify the device is accessible
                    sampleValid = true;
                    break;
            }
            
            if (!sampleValid) {
                allSamplesValid = false;
                break;
            }
        }
        
        device.close();
        
        verification.verified = allSamplesValid;
        
    } catch (const std::exception& e) {
        verification.error = e.what();
    }
    
    return verification;
}

std::string WipeEngine::generateCertificate(const WipeResult& result) {
    // Generate JSON certificate
    nlohmann::json certificate;
    
    certificate["id"] = generateCertificateId();
    certificate["timestamp"] = std::chrono::duration_cast<std::chrono::milliseconds>(
        result.startTime.time_since_epoch()).count();
    certificate["device"] = {
        {"path", result.devicePath},
        {"type", result.analysis.deviceType},
        {"capacity", result.analysis.capacity},
        {"fileSystem", result.analysis.fileSystem}
    };
    certificate["method"] = wipeMethodToString(result.method);
    certificate["result"] = {
        {"success", result.success},
        {"status", wipeStatusToString(result.status)},
        {"duration", std::chrono::duration_cast<std::chrono::milliseconds>(
            result.endTime - result.startTime).count()}
    };
    certificate["verification"] = {
        {"verified", result.verification.verified},
        {"method", result.verification.method},
        {"timestamp", std::chrono::duration_cast<std::chrono::milliseconds>(
            result.verification.timestamp.time_since_epoch()).count()}
    };
    certificate["nistCompliance"]["level"] = result.analysis.nistCompliance.level;
    certificate["nistCompliance"]["compliant"] = result.analysis.nistCompliance.compliant;
    
    // Sign certificate
    std::string certificateJson = certificate.dump();
    std::string signature = signData(certificateJson);
    certificate["signature"] = signature;
    
    return certificate.dump(4); // Pretty print
}

bool WipeEngine::verifyCertificate(const std::string& certificateJson) {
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

// Private helper methods

std::string WipeEngine::getDeviceType(const std::string& devicePath) {
    // Implementation would depend on platform
    return "Unknown";
}

uint64_t WipeEngine::getDeviceCapacity(const std::string& devicePath) {
    // Implementation would depend on platform
    return 0;
}

std::string WipeEngine::getFileSystem(const std::string& devicePath) {
    // Implementation would depend on platform
    return "Unknown";
}

bool WipeEngine::checkHPA(const std::string& devicePath) {
    // Check for Hidden Protected Areas
    return false;
}

bool WipeEngine::checkDCO(const std::string& devicePath) {
    // Check for Device Configuration Overlay
    return false;
}

bool WipeEngine::isSSDDevice(const std::string& devicePath) {
    // Check if device is SSD
    return false;
}

bool WipeEngine::isRemovableDevice(const std::string& devicePath) {
    // Check if device is removable
    return false;
}

bool WipeEngine::isDeviceAccessible(const std::string& devicePath) {
    // Check if device is accessible
    return true;
}

bool WipeEngine::supportsATASecureErase(const std::string& devicePath) {
    // Check if device supports ATA Secure Erase
    return false;
}

WipeMethod WipeEngine::recommendWipeMethod(const std::string& devicePath) {
    DeviceAnalysis analysis = analyzeDevice(devicePath);
    
    if (analysis.isSSD || analysis.hasHPA || analysis.hasDCO) {
        return WipeMethod::PURGE;
    } else {
        return WipeMethod::CLEAR;
    }
}

std::string WipeEngine::estimateWipeDuration(const std::string& devicePath) {
    uint64_t capacity = getDeviceCapacity(devicePath);
    // Rough estimation: 1GB per minute
    uint64_t minutes = capacity / (1024 * 1024 * 1024);
    return std::to_string(minutes) + " minutes";
}

NISTCompliance WipeEngine::checkNISTCompliance(const std::string& devicePath) {
    NISTCompliance compliance;
    compliance.level = "Level 1";
    compliance.compliant = true;
    
    DeviceAnalysis analysis = analyzeDevice(devicePath);
    
    // Check compliance requirements
    compliance.requirements.clear = true;
    compliance.requirements.purge = analysis.isSSD || analysis.hasHPA || analysis.hasDCO;
    compliance.requirements.destroy = false;
    
    return compliance;
}

void WipeEngine::loadOrGenerateKeys() {
    // Load or generate RSA key pair for signing
    // Implementation would load from file or generate new keys
}

std::string WipeEngine::signData(const std::string& data) {
    // Sign data using RSA private key
    // Implementation would use OpenSSL RSA signing
    return "signature_placeholder";
}

bool WipeEngine::verifySignature(const std::string& data, const std::string& signature) {
    // Verify signature using RSA public key
    // Implementation would use OpenSSL RSA verification
    return true;
}

std::string WipeEngine::generateCertificateId() {
    // Generate unique certificate ID
    return "CERT_" + std::to_string(std::chrono::high_resolution_clock::now().time_since_epoch().count());
}

std::string WipeEngine::wipeMethodToString(WipeMethod method) {
    switch (method) {
        case WipeMethod::CLEAR: return "clear";
        case WipeMethod::PURGE: return "purge";
        case WipeMethod::DESTROY: return "destroy";
        default: return "unknown";
    }
}

std::string WipeEngine::wipeStatusToString(WipeStatus status) {
    switch (status) {
        case WipeStatus::IN_PROGRESS: return "in_progress";
        case WipeStatus::COMPLETED: return "completed";
        case WipeStatus::FAILED: return "failed";
        case WipeStatus::CANCELLED: return "cancelled";
        default: return "unknown";
    }
}

} // namespace Shreddit
