#pragma once

#include <string>
#include <vector>
#include <chrono>
#include <memory>

namespace Shreddit {

// Forward declarations
struct BootableOptions;

// Main BootableBuilder class
class BootableBuilder {
public:
    BootableBuilder();
    ~BootableBuilder();

    std::string createBootableISO(const BootableOptions& options);
    std::string createBootableUSB(const std::string& devicePath, const BootableOptions& options);

private:
    void initialize();
    void cleanup();
    
    void prepareISOStructure(const std::string& buildDir, const BootableOptions& options);
    void prepareUSBStructure(const std::string& buildDir, const BootableOptions& options);
    void copyApplicationFiles(const std::string& buildDir, const BootableOptions& options);
    void createBootConfiguration(const std::string& buildDir, const BootableOptions& options);
    
    void createISOLinuxConfig(const std::string& buildDir, const BootableOptions& options);
    void createGRUBConfig(const std::string& buildDir, const BootableOptions& options);
    void createUEFIConfig(const std::string& buildDir, const BootableOptions& options);
    
    std::string generateBootConfig(const BootableOptions& options);
    std::string generateStartupScript(const BootableOptions& options);
    std::string generateShutdownScript(const BootableOptions& options);
    
    std::string generateISOImage(const std::string& buildDir, const BootableOptions& options);
    void writeToUSBDevice(const std::string& buildDir, const std::string& devicePath, const BootableOptions& options);
    
    void validateUSBDevice(const std::string& devicePath);
    void verifyISO(const std::string& isoPath);
    void verifyUSB(const std::string& devicePath);
    
    // Private helper methods
    void setupBuildEnvironment();
    void cleanupBuildEnvironment();
    void loadConfiguration();
    
    std::string createBuildDirectory(const std::string& type);
    void copyFile(const std::string& source, const std::string& destination);
    void writeFile(const std::string& path, const std::string& content);
    void setExecutablePermissions(const std::string& path);
    std::string getCurrentTimestamp();
    
    void createPartitionTable(const std::string& devicePath, const BootableOptions& options);
    void formatPartition(const std::string& devicePath, const BootableOptions& options);
    std::string mountPartition(const std::string& devicePath, const BootableOptions& options);
    void copyFilesToUSB(const std::string& buildDir, const std::string& mountPoint, const BootableOptions& options);
    void unmountPartition(const std::string& mountPoint);
};

// BootableOptions structure
struct BootableOptions {
    std::string outputPath;
    bool autoStart = false;
    bool safeMode = false;
    bool debugMode = false;
    std::string defaultMethod = "clear";
    bool simulationMode = false;
    bool verifyWipe = true;
    bool generateCertificate = true;
    bool nistCompliance = true;
    std::string nistLevel = "Level 1";
    std::string logLevel = "info";
    bool networkEnabled = false;
    std::string verificationServer;
    bool includeCertificates = true;
};

} // namespace Shreddit
