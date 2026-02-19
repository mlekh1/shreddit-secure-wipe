#include <napi.h>
#include "../../certificate_system/include/certificate_generator.h"
#include <memory>

class CertificateGeneratorWrapper : public Napi::ObjectWrap<CertificateGeneratorWrapper> {
public:
    static Napi::Object Init(Napi::Env env, Napi::Object exports);
    CertificateGeneratorWrapper(const Napi::CallbackInfo& info);
    ~CertificateGeneratorWrapper();

private:
    static Napi::FunctionReference constructor;
    std::unique_ptr<Shreddit::CertificateGenerator> certificateGenerator;

    Napi::Value GenerateCertificate(const Napi::CallbackInfo& info);
    Napi::Value VerifyCertificate(const Napi::CallbackInfo& info);
    Napi::Value GetCertificateHistory(const Napi::CallbackInfo& info);
};

Napi::FunctionReference CertificateGeneratorWrapper::constructor;

Napi::Object CertificateGeneratorWrapper::Init(Napi::Env env, Napi::Object exports) {
    Napi::HandleScope scope(env);

    Napi::Function func = DefineClass(env, "CertificateGenerator", {
        InstanceMethod("generateCertificate", &CertificateGeneratorWrapper::GenerateCertificate),
        InstanceMethod("verifyCertificate", &CertificateGeneratorWrapper::VerifyCertificate),
        InstanceMethod("getCertificateHistory", &CertificateGeneratorWrapper::GetCertificateHistory)
    });

    constructor = Napi::Persistent(func);
    constructor.SuppressDestruct();

    exports.Set("CertificateGenerator", func);
    return exports;
}

CertificateGeneratorWrapper::CertificateGeneratorWrapper(const Napi::CallbackInfo& info) 
    : Napi::ObjectWrap<CertificateGeneratorWrapper>(info) {
    certificateGenerator = std::make_unique<Shreddit::CertificateGenerator>();
}

CertificateGeneratorWrapper::~CertificateGeneratorWrapper() {
    certificateGenerator.reset();
}

Napi::Value CertificateGeneratorWrapper::GenerateCertificate(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (info.Length() < 1 || !info[0].IsObject()) {
        Napi::TypeError::New(env, "Expected object argument").ThrowAsJavaScriptException();
        return env.Null();
    }
    
    Napi::Object wipeResult = info[0].As<Napi::Object>();
    
    try {
        // Create a mock WipeResult from the JavaScript object
        // In a real implementation, you would properly convert the JS object to C++ struct
        Shreddit::WipeResult result;
        // Populate result from wipeResult object...
        
        std::string certificate = certificateGenerator->generateCertificate(result);
        
        Napi::Object resultObj = Napi::Object::New(env);
        resultObj.Set("success", true);
        resultObj.Set("certificate", certificate);
        
        return resultObj;
    } catch (const std::exception& e) {
        Napi::Object result = Napi::Object::New(env);
        result.Set("success", false);
        result.Set("error", e.what());
        return result;
    }
}

Napi::Value CertificateGeneratorWrapper::VerifyCertificate(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (info.Length() < 1 || !info[0].IsString()) {
        Napi::TypeError::New(env, "Expected string argument").ThrowAsJavaScriptException();
        return env.Null();
    }
    
    std::string certificateJson = info[0].As<Napi::String>().Utf8Value();
    
    try {
        bool isValid = certificateGenerator->verifyCertificate(certificateJson);
        
        Napi::Object result = Napi::Object::New(env);
        result.Set("success", true);
        result.Set("isValid", isValid);
        
        return result;
    } catch (const std::exception& e) {
        Napi::Object result = Napi::Object::New(env);
        result.Set("success", false);
        result.Set("error", e.what());
        return result;
    }
}

Napi::Value CertificateGeneratorWrapper::GetCertificateHistory(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    try {
        auto history = certificateGenerator->getCertificateHistory();
        Napi::Array historyArray = Napi::Array::New(env);
        
        for (size_t i = 0; i < history.size(); ++i) {
            const auto& cert = history[i];
            Napi::Object certObj = Napi::Object::New(env);
            
            certObj.Set("id", cert.id);
            certObj.Set("timestamp", static_cast<double>(std::chrono::duration_cast<std::chrono::milliseconds>(
                cert.timestamp.time_since_epoch()).count()));
            certObj.Set("version", cert.version);
            certObj.Set("hash", cert.hash);
            certObj.Set("signature", cert.signature);
            
            // Device info
            Napi::Object deviceObj = Napi::Object::New(env);
            deviceObj.Set("path", cert.device.path);
            deviceObj.Set("type", cert.device.type);
            deviceObj.Set("capacity", static_cast<double>(cert.device.capacity));
            deviceObj.Set("fileSystem", cert.device.fileSystem);
            deviceObj.Set("isSSD", cert.device.isSSD);
            deviceObj.Set("hasHPA", cert.device.hasHPA);
            deviceObj.Set("hasDCO", cert.device.hasDCO);
            certObj.Set("device", deviceObj);
            
            // Wipe info
            Napi::Object wipeObj = Napi::Object::New(env);
            wipeObj.Set("method", cert.wipe.method);
            wipeObj.Set("startTime", static_cast<double>(std::chrono::duration_cast<std::chrono::milliseconds>(
                cert.wipe.startTime.time_since_epoch()).count()));
            wipeObj.Set("endTime", static_cast<double>(std::chrono::duration_cast<std::chrono::milliseconds>(
                cert.wipe.endTime.time_since_epoch()).count()));
            wipeObj.Set("duration", static_cast<double>(cert.wipe.duration));
            wipeObj.Set("status", cert.wipe.status);
            wipeObj.Set("success", cert.wipe.success);
            certObj.Set("wipe", wipeObj);
            
            // Verification info
            Napi::Object verificationObj = Napi::Object::New(env);
            verificationObj.Set("verified", cert.verification.verified);
            verificationObj.Set("method", cert.verification.method);
            verificationObj.Set("timestamp", static_cast<double>(std::chrono::duration_cast<std::chrono::milliseconds>(
                cert.verification.timestamp.time_since_epoch()).count()));
            certObj.Set("verification", verificationObj);
            
            // NIST compliance
            Napi::Object nistObj = Napi::Object::New(env);
            nistObj.Set("level", cert.nistCompliance.level);
            nistObj.Set("compliant", cert.nistCompliance.compliant);
            certObj.Set("nistCompliance", nistObj);
            
            // System info
            Napi::Object systemObj = Napi::Object::New(env);
            systemObj.Set("platform", cert.system.platform);
            systemObj.Set("version", cert.system.version);
            systemObj.Set("hostname", cert.system.hostname);
            systemObj.Set("architecture", cert.system.architecture);
            certObj.Set("system", systemObj);
            
            historyArray.Set(i, certObj);
        }
        
        Napi::Object result = Napi::Object::New(env);
        result.Set("success", true);
        result.Set("history", historyArray);
        
        return result;
    } catch (const std::exception& e) {
        Napi::Object result = Napi::Object::New(env);
        result.Set("success", false);
        result.Set("error", e.what());
        return result;
    }
}

Napi::Object Init(Napi::Env env, Napi::Object exports) {
    return CertificateGeneratorWrapper::Init(env, exports);
}

NODE_API_MODULE(certificate_generator_addon, Init)
