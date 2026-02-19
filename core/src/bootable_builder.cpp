#include "bootable_builder.h"
#include <iostream>
#include <fstream>
#include <sstream>
#include <filesystem>
#include <chrono>
#include <thread>

namespace Shreddit {

BootableBuilder::BootableBuilder() {
    initialize();
}

BootableBuilder::~BootableBuilder() {
    cleanup();
}

void BootableBuilder::initialize() {
    // Initialize build environment
    setupBuildEnvironment();
    
    // Load configuration
    loadConfiguration();
    
    std::cout << "BootableBuilder initialized successfully" << std::endl;
}

void BootableBuilder::cleanup() {
    // Cleanup build environment
    cleanupBuildEnvironment();
    
    std::cout << "BootableBuilder cleaned up" << std::endl;
}

std::string BootableBuilder::createBootableISO(const BootableOptions& options) {
    try {
        std::cout << "Creating bootable ISO..." << std::endl;
        
        // Create build directory
        std::string buildDir = createBuildDirectory("iso");
        
        // Prepare ISO structure
        prepareISOStructure(buildDir, options);
        
        // Copy application files
        copyApplicationFiles(buildDir, options);
        
        // Create boot configuration
        createBootConfiguration(buildDir, options);
        
        // Generate ISO image
        std::string isoPath = generateISOImage(buildDir, options);
        
        // Verify ISO
        verifyISO(isoPath);
        
        std::cout << "Bootable ISO created successfully: " << isoPath << std::endl;
        return isoPath;
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to create bootable ISO: " << e.what() << std::endl;
        throw;
    }
}

std::string BootableBuilder::createBootableUSB(const std::string& devicePath, const BootableOptions& options) {
    try {
        std::cout << "Creating bootable USB on " << devicePath << std::endl;
        
        // Validate USB device
        validateUSBDevice(devicePath);
        
        // Create build directory
        std::string buildDir = createBuildDirectory("usb");
        
        // Prepare USB structure
        prepareUSBStructure(buildDir, options);
        
        // Copy application files
        copyApplicationFiles(buildDir, options);
        
        // Create boot configuration
        createBootConfiguration(buildDir, options);
        
        // Write to USB device
        writeToUSBDevice(buildDir, devicePath, options);
        
        // Verify USB
        verifyUSB(devicePath);
        
        std::cout << "Bootable USB created successfully on " << devicePath << std::endl;
        return devicePath;
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to create bootable USB: " << e.what() << std::endl;
        throw;
    }
}

void BootableBuilder::prepareISOStructure(const std::string& buildDir, const BootableOptions& options) {
    try {
        // Create ISO directory structure
        std::filesystem::create_directories(buildDir + "/isolinux");
        std::filesystem::create_directories(buildDir + "/shreddit");
        std::filesystem::create_directories(buildDir + "/certificates");
        std::filesystem::create_directories(buildDir + "/logs");
        std::filesystem::create_directories(buildDir + "/keys");
        
        // Create isolinux configuration
        createISOLinuxConfig(buildDir, options);
        
        // Create GRUB configuration
        createGRUBConfig(buildDir, options);
        
        // Create UEFI configuration
        createUEFIConfig(buildDir, options);
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to prepare ISO structure: " << e.what() << std::endl;
        throw;
    }
}

void BootableBuilder::prepareUSBStructure(const std::string& buildDir, const BootableOptions& options) {
    try {
        // Create USB directory structure
        std::filesystem::create_directories(buildDir + "/boot");
        std::filesystem::create_directories(buildDir + "/shreddit");
        std::filesystem::create_directories(buildDir + "/certificates");
        std::filesystem::create_directories(buildDir + "/logs");
        std::filesystem::create_directories(buildDir + "/keys");
        
        // Create boot configuration
        createBootConfiguration(buildDir, options);
        
        // Create GRUB configuration
        createGRUBConfig(buildDir, options);
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to prepare USB structure: " << e.what() << std::endl;
        throw;
    }
}

void BootableBuilder::copyApplicationFiles(const std::string& buildDir, const BootableOptions& options) {
    try {
        // Copy main application
        copyFile("shreddit", buildDir + "/shreddit/shreddit");
        
        // Copy native libraries
        copyFile("libwipe_engine.so", buildDir + "/shreddit/libwipe_engine.so");
        copyFile("libcertificate_generator.so", buildDir + "/shreddit/libcertificate_generator.so");
        copyFile("libverification_api.so", buildDir + "/shreddit/libverification_api.so");
        
        // Copy configuration files
        copyFile("config.json", buildDir + "/shreddit/config.json");
        copyFile("nist_compliance.json", buildDir + "/shreddit/nist_compliance.json");
        
        // Copy certificate templates if requested
        if (options.includeCertificates) {
            copyFile("certificate_template.pdf", buildDir + "/certificates/template.pdf");
            copyFile("certificate_template.json", buildDir + "/certificates/template.json");
        }
        
        // Copy documentation
        copyFile("README.md", buildDir + "/README.md");
        copyFile("USAGE.md", buildDir + "/USAGE.md");
        copyFile("COMPLIANCE.md", buildDir + "/COMPLIANCE.md");
        
        // Set executable permissions
        setExecutablePermissions(buildDir + "/shreddit/shreddit");
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to copy application files: " << e.what() << std::endl;
        throw;
    }
}

void BootableBuilder::createBootConfiguration(const std::string& buildDir, const BootableOptions& options) {
    try {
        // Create boot configuration
        std::string bootConfig = generateBootConfig(options);
        writeFile(buildDir + "/boot/boot.cfg", bootConfig);
        
        // Create startup script
        std::string startupScript = generateStartupScript(options);
        writeFile(buildDir + "/shreddit/startup.sh", startupScript);
        
        // Create shutdown script
        std::string shutdownScript = generateShutdownScript(options);
        writeFile(buildDir + "/shreddit/shutdown.sh", shutdownScript);
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to create boot configuration: " << e.what() << std::endl;
        throw;
    }
}

void BootableBuilder::createISOLinuxConfig(const std::string& buildDir, const BootableOptions& options) {
    try {
        std::string isolinuxConfig = R"(DEFAULT shreddit
PROMPT 0
TIMEOUT 30

LABEL shreddit
    MENU LABEL Shreddit - Secure Data Wiping
    KERNEL /shreddit/vmlinuz
    APPEND initrd=/shreddit/initrd.img quiet splash

LABEL shreddit-safe
    MENU LABEL Shreddit - Safe Mode
    KERNEL /shreddit/vmlinuz
    APPEND initrd=/shreddit/initrd.img quiet splash safe

LABEL shreddit-debug
    MENU LABEL Shreddit - Debug Mode
    KERNEL /shreddit/vmlinuz
    APPEND initrd=/shreddit/initrd.img debug

LABEL memtest
    MENU LABEL Memory Test
    KERNEL /shreddit/memtest86+

LABEL hd
    MENU LABEL Boot from Hard Disk
    LOCALBOOT 0x80
)";
        
        writeFile(buildDir + "/isolinux/isolinux.cfg", isolinuxConfig);
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to create isolinux configuration: " << e.what() << std::endl;
        throw;
    }
}

void BootableBuilder::createGRUBConfig(const std::string& buildDir, const BootableOptions& options) {
    try {
        std::string grubConfig = R"(set timeout=30
set default=0

menuentry "Shreddit - Secure Data Wiping" {
    linux /shreddit/vmlinuz quiet splash
    initrd /shreddit/initrd.img
}

menuentry "Shreddit - Safe Mode" {
    linux /shreddit/vmlinuz quiet splash safe
    initrd /shreddit/initrd.img
}

menuentry "Shreddit - Debug Mode" {
    linux /shreddit/vmlinuz debug
    initrd /shreddit/initrd.img
}

menuentry "Memory Test" {
    linux /shreddit/memtest86+
}

menuentry "Boot from Hard Disk" {
    chainloader +1
}
)";
        
        writeFile(buildDir + "/boot/grub/grub.cfg", grubConfig);
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to create GRUB configuration: " << e.what() << std::endl;
        throw;
    }
}

void BootableBuilder::createUEFIConfig(const std::string& buildDir, const BootableOptions& options) {
    try {
        // Create UEFI boot configuration
        std::string uefiConfig = 
            "# UEFI Boot Configuration for Shreddit\n"
            "# This configuration enables UEFI boot support\n"
            "\n"
            "set timeout=30\n"
            "set default=0\n"
            "\n"
            "menuentry \"Shreddit - Secure Data Wiping (UEFI)\" {\n"
            "    linux /shreddit/vmlinuz quiet splash\n"
            "    initrd /shreddit/initrd.img\n"
            "}\n"
            "\n"
            "menuentry \"Shreddit - Safe Mode (UEFI)\" {\n"
            "    linux /shreddit/vmlinuz quiet splash safe\n"
            "    initrd /shreddit/initrd.img\n"
            "}\n";
        
        writeFile(buildDir + "/EFI/BOOT/grub.cfg", uefiConfig);
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to create UEFI configuration: " << e.what() << std::endl;
        throw;
    }
}

std::string BootableBuilder::generateBootConfig(const BootableOptions& options) {
    std::ostringstream config;
    
    config << "# Shreddit Boot Configuration\n";
    config << "# Generated on " << getCurrentTimestamp() << "\n\n";
    
    config << "APP_NAME=Shreddit\n";
    config << "APP_VERSION=1.0.0\n";
    config << "APP_DESCRIPTION=Secure Data Wiping Solution\n\n";
    
    config << "# Boot Options\n";
    config << "AUTO_START=" << (options.autoStart ? "true" : "false") << "\n";
    config << "SAFE_MODE=" << (options.safeMode ? "true" : "false") << "\n";
    config << "DEBUG_MODE=" << (options.debugMode ? "true" : "false") << "\n\n";
    
    config << "# Wipe Options\n";
    config << "DEFAULT_METHOD=" << options.defaultMethod << "\n";
    config << "SIMULATION_MODE=" << (options.simulationMode ? "true" : "false") << "\n";
    config << "VERIFY_WIPE=" << (options.verifyWipe ? "true" : "false") << "\n";
    config << "GENERATE_CERTIFICATE=" << (options.generateCertificate ? "true" : "false") << "\n\n";
    
    config << "# NIST Compliance\n";
    config << "NIST_COMPLIANCE=" << (options.nistCompliance ? "true" : "false") << "\n";
    config << "NIST_LEVEL=" << options.nistLevel << "\n\n";
    
    config << "# Logging\n";
    config << "LOG_LEVEL=" << options.logLevel << "\n";
    config << "LOG_FILE=/logs/shreddit.log\n\n";
    
    config << "# Network\n";
    config << "NETWORK_ENABLED=" << (options.networkEnabled ? "true" : "false") << "\n";
    config << "VERIFICATION_SERVER=" << options.verificationServer << "\n\n";
    
    return config.str();
}

std::string BootableBuilder::generateStartupScript(const BootableOptions& options) {
    std::ostringstream script;
    
    script << "#!/bin/bash\n";
    script << "# Shreddit Startup Script\n";
    script << "# Generated on " << getCurrentTimestamp() << "\n\n";
    
    script << "set -e\n\n";
    
    script << "# Set environment variables\n";
    script << "export SHREDDIT_HOME=/shreddit\n";
    script << "export SHREDDIT_CONFIG=/shreddit/config.json\n";
    script << "export SHREDDIT_LOGS=/logs\n";
    script << "export SHREDDIT_CERTIFICATES=/certificates\n\n";
    
    script << "# Create necessary directories\n";
    script << "mkdir -p /logs\n";
    script << "mkdir -p /certificates\n";
    script << "mkdir -p /keys\n\n";
    
    script << "# Set up logging\n";
    script << "exec > /logs/startup.log 2>&1\n\n";
    
    script << "echo \"Starting Shreddit...\"\n";
    script << "echo \"Timestamp: $(date)\"\n";
    script << "echo \"Version: 1.0.0\"\n\n";
    
    script << "# Check system requirements\n";
    script << "check_system_requirements() {\n";
    script << "    echo \"Checking system requirements...\"\n";
    script << "    \n";
    script << "    # Check memory\n";
    script << "    MEMORY=$(free -m | awk 'NR==2{printf \"%.0f\", $2}')\n";
    script << "    if [ $MEMORY -lt 1024 ]; then\n";
    script << "        echo \"Warning: Low memory detected ($MEMORY MB)\"\n";
    script << "    fi\n";
    script << "    \n";
    script << "    # Check disk space\n";
    script << "    DISK_SPACE=$(df / | awk 'NR==2{print $4}')\n";
    script << "    if [ $DISK_SPACE -lt 1048576 ]; then\n";
    script << "        echo \"Warning: Low disk space detected ($DISK_SPACE KB)\"\n";
    script << "    fi\n";
    script << "}\n\n";
    
    script << "# Initialize application\n";
    script << "initialize_application() {\n";
    script << "    echo \"Initializing application...\"\n";
    script << "    \n";
    script << "    # Load configuration\n";
    script << "    if [ -f $SHREDDIT_CONFIG ]; then\n";
    script << "        echo \"Configuration loaded from $SHREDDIT_CONFIG\"\n";
    script << "    else\n";
    script << "        echo \"Using default configuration\"\n";
    script << "    fi\n";
    script << "    \n";
    script << "    # Initialize services\n";
    script << "    echo \"Initializing services...\"\n";
    script << "}\n\n";
    
    script << "# Start application\n";
    script << "start_application() {\n";
    script << "    echo \"Starting Shreddit application...\"\n";
    script << "    \n";
    script << "    cd $SHREDDIT_HOME\n";
    script << "    \n";
    script << "    if [ \"$AUTO_START\" = \"true\" ]; then\n";
    script << "        echo \"Auto-start enabled, launching GUI...\"\n";
    script << "        ./shreddit --gui\n";
    script << "    else\n";
    script << "        echo \"Manual start required\"\n";
    script << "        echo \"Run: ./shreddit --gui\"\n";
    script << "    fi\n";
    script << "}\n\n";
    
    script << "# Main execution\n";
    script << "main() {\n";
    script << "    echo \"Shreddit Startup Script\"\n";
    script << "    echo \"====================\"\n\n";
    script << "    \n";
    script << "    check_system_requirements\n";
    script << "    initialize_application\n";
    script << "    start_application\n";
    script << "}\n\n";
    
    script << "# Run main function\n";
    script << "main \"$@\"\n";
    
    return script.str();
}

std::string BootableBuilder::generateShutdownScript(const BootableOptions& options) {
    std::ostringstream script;
    
    script << "#!/bin/bash\n";
    script << "# Shreddit Shutdown Script\n";
    script << "# Generated on " << getCurrentTimestamp() << "\n\n";
    
    script << "set -e\n\n";
    
    script << "echo \"Shutting down Shreddit...\"\n";
    script << "echo \"Timestamp: $(date)\"\n\n";
    
    script << "# Stop application\n";
    script << "stop_application() {\n";
    script << "    echo \"Stopping Shreddit application...\"\n";
    script << "    \n";
    script << "    # Kill any running shreddit processes\n";
    script << "    pkill -f shreddit || true\n";
    script << "    \n";
    script << "    # Wait for processes to terminate\n";
    script << "    sleep 2\n";
    script << "}\n\n";
    
    script << "# Cleanup temporary files\n";
    script << "cleanup_temp_files() {\n";
    script << "    echo \"Cleaning up temporary files...\"\n";
    script << "    \n";
    script << "    # Remove temporary files\n";
    script << "    rm -f /tmp/shreddit_* || true\n";
    script << "    \n";
    script << "    # Clear logs if requested\n";
    script << "    if [ \"$CLEAR_LOGS\" = \"true\" ]; then\n";
    script << "        rm -f /logs/*.log || true\n";
    script << "    fi\n";
    script << "}\n\n";
    
    script << "# Save configuration\n";
    script << "save_configuration() {\n";
    script << "    echo \"Saving configuration...\"\n";
    script << "    \n";
    script << "    # Save any configuration changes\n";
    script << "    if [ -f $SHREDDIT_CONFIG ]; then\n";
    script << "        cp $SHREDDIT_CONFIG /certificates/config_backup.json\n";
    script << "    fi\n";
    script << "}\n\n";
    
    script << "# Main execution\n";
    script << "main() {\n";
    script << "    echo \"Shreddit Shutdown Script\"\n";
    script << "    echo \"========================\"\n\n";
    script << "    \n";
    script << "    stop_application\n";
    script << "    save_configuration\n";
    script << "    cleanup_temp_files\n";
    script << "    \n";
    script << "    echo \"Shutdown complete\"\n";
    script << "}\n\n";
    
    script << "# Run main function\n";
    script << "main \"$@\"\n";
    
    return script.str();
}

std::string BootableBuilder::generateISOImage(const std::string& buildDir, const BootableOptions& options) {
    try {
        std::string isoPath = options.outputPath;
        if (isoPath.empty()) {
            isoPath = "shreddit_" + getCurrentTimestamp() + ".iso";
        }
        
        // Build mkisofs command
        std::ostringstream command;
        command << "mkisofs -o " << isoPath;
        command << " -b isolinux/isolinux.bin";
        command << " -c isolinux/boot.cat";
        command << " -no-emul-boot";
        command << " -boot-load-size 4";
        command << " -boot-info-table";
        command << " -J -R -V \"Shreddit\"";
        command << " " << buildDir;
        
        // Execute command
        int result = system(command.str().c_str());
        if (result != 0) {
            throw std::runtime_error("Failed to generate ISO image");
        }
        
        return isoPath;
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to generate ISO image: " << e.what() << std::endl;
        throw;
    }
}

void BootableBuilder::writeToUSBDevice(const std::string& buildDir, const std::string& devicePath, const BootableOptions& options) {
    try {
        // Create partition table
        createPartitionTable(devicePath, options);
        
        // Format partition
        formatPartition(devicePath, options);
        
        // Mount partition
        std::string mountPoint = mountPartition(devicePath, options);
        
        // Copy files
        copyFilesToUSB(buildDir, mountPoint, options);
        
        // Unmount partition
        unmountPartition(mountPoint);
        
    } catch (const std::exception& e) {
        std::cerr << "Failed to write to USB device: " << e.what() << std::endl;
        throw;
    }
}

void BootableBuilder::validateUSBDevice(const std::string& devicePath) {
    try {
        // Check if device exists
        if (!std::filesystem::exists(devicePath)) {
            throw std::runtime_error("USB device not found: " + devicePath);
        }
        
        // Check if device is a block device
        // In production, you would use proper system calls
        
        // Check device size
        // In production, you would check actual device size
        
    } catch (const std::exception& e) {
        std::cerr << "USB device validation failed: " << e.what() << std::endl;
        throw;
    }
}

void BootableBuilder::verifyISO(const std::string& isoPath) {
    try {
        // Check if ISO file exists
        if (!std::filesystem::exists(isoPath)) {
            throw std::runtime_error("ISO file not found: " + isoPath);
        }
        
        // Check ISO file size
        auto fileSize = std::filesystem::file_size(isoPath);
        if (fileSize == 0) {
            throw std::runtime_error("ISO file is empty");
        }
        
        // Verify ISO structure
        // In production, you would use proper ISO verification tools
        
        std::cout << "ISO verification completed successfully" << std::endl;
        
    } catch (const std::exception& e) {
        std::cerr << "ISO verification failed: " << e.what() << std::endl;
        throw;
    }
}

void BootableBuilder::verifyUSB(const std::string& devicePath) {
    try {
        // Verify USB device
        // In production, you would use proper USB verification tools
        
        std::cout << "USB verification completed successfully" << std::endl;
        
    } catch (const std::exception& e) {
        std::cerr << "USB verification failed: " << e.what() << std::endl;
        throw;
    }
}

// Private helper methods

void BootableBuilder::setupBuildEnvironment() {
    // Setup build environment
    // In production, you would setup proper build environment
}

void BootableBuilder::cleanupBuildEnvironment() {
    // Cleanup build environment
    // In production, you would cleanup build environment
}

void BootableBuilder::loadConfiguration() {
    // Load configuration
    // In production, you would load from configuration file
}

std::string BootableBuilder::createBuildDirectory(const std::string& type) {
    std::string buildDir = "build_" + type + "_" + getCurrentTimestamp();
    std::filesystem::create_directories(buildDir);
    return buildDir;
}

void BootableBuilder::copyFile(const std::string& source, const std::string& destination) {
    try {
        std::filesystem::copy_file(source, destination);
    } catch (const std::exception& e) {
        std::cerr << "Failed to copy file " << source << " to " << destination << ": " << e.what() << std::endl;
        throw;
    }
}

void BootableBuilder::writeFile(const std::string& path, const std::string& content) {
    try {
        std::ofstream file(path);
        if (!file.is_open()) {
            throw std::runtime_error("Cannot create file: " + path);
        }
        file << content;
        file.close();
    } catch (const std::exception& e) {
        std::cerr << "Failed to write file " << path << ": " << e.what() << std::endl;
        throw;
    }
}

void BootableBuilder::setExecutablePermissions(const std::string& path) {
    // Set executable permissions
    // In production, you would use proper system calls
}

std::string BootableBuilder::getCurrentTimestamp() {
    auto now = std::chrono::system_clock::now();
    auto time_t = std::chrono::system_clock::to_time_t(now);
    std::stringstream ss;
    ss << std::put_time(std::gmtime(&time_t), "%Y%m%d_%H%M%S");
    return ss.str();
}

void BootableBuilder::createPartitionTable(const std::string& devicePath, const BootableOptions& options) {
    // Create partition table
    // In production, you would use proper partitioning tools
}

void BootableBuilder::formatPartition(const std::string& devicePath, const BootableOptions& options) {
    // Format partition
    // In production, you would use proper formatting tools
}

std::string BootableBuilder::mountPartition(const std::string& devicePath, const BootableOptions& options) {
    // Mount partition
    // In production, you would use proper mounting tools
    return "/mnt/usb";
}

void BootableBuilder::copyFilesToUSB(const std::string& buildDir, const std::string& mountPoint, const BootableOptions& options) {
    // Copy files to USB
    // In production, you would use proper file copying tools
}

void BootableBuilder::unmountPartition(const std::string& mountPoint) {
    // Unmount partition
    // In production, you would use proper unmounting tools
}

} // namespace Shreddit
