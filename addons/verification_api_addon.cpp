#include <napi.h>
#include "../../verification_system/include/verification_api.h"
#include <memory>

class VerificationAPIWrapper : public Napi::ObjectWrap<VerificationAPIWrapper> {
public:
    static Napi::Object Init(Napi::Env env, Napi::Object exports);
    VerificationAPIWrapper(const Napi::CallbackInfo& info);
    ~VerificationAPIWrapper();

private:
    static Napi::FunctionReference constructor;
    std::unique_ptr<Shreddit::VerificationAPI> verificationAPI;

    Napi::Value VerifyCertificate(const Napi::CallbackInfo& info);
    Napi::Value VerifyCertificateFromFile(const Napi::CallbackInfo& info);
    Napi::Value GetVerificationHistory(const Napi::CallbackInfo& info);
    Napi::Value GetVerificationStatistics(const Napi::CallbackInfo& info);
};

Napi::FunctionReference VerificationAPIWrapper::constructor;

Napi::Object VerificationAPIWrapper::Init(Napi::Env env, Napi::Object exports) {
    Napi::HandleScope scope(env);

    Napi::Function func = DefineClass(env, "VerificationAPI", {
        InstanceMethod("verifyCertificate", &VerificationAPIWrapper::VerifyCertificate),
        InstanceMethod("verifyCertificateFromFile", &VerificationAPIWrapper::VerifyCertificateFromFile),
        InstanceMethod("getVerificationHistory", &VerificationAPIWrapper::GetVerificationHistory),
        InstanceMethod("getVerificationStatistics", &VerificationAPIWrapper::GetVerificationStatistics)
    });

    constructor = Napi::Persistent(func);
    constructor.SuppressDestruct();

    exports.Set("VerificationAPI", func);
    return exports;
}

VerificationAPIWrapper::VerificationAPIWrapper(const Napi::CallbackInfo& info) 
    : Napi::ObjectWrap<VerificationAPIWrapper>(info) {
    verificationAPI = std::make_unique<Shreddit::VerificationAPI>();
}

VerificationAPIWrapper::~VerificationAPIWrapper() {
    verificationAPI.reset();
}

Napi::Value VerificationAPIWrapper::VerifyCertificate(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (info.Length() < 1 || !info[0].IsString()) {
        Napi::TypeError::New(env, "Expected string argument").ThrowAsJavaScriptException();
        return env.Null();
    }
    
    std::string certificateJson = info[0].As<Napi::String>().Utf8Value();
    
    try {
        auto result = verificationAPI->verifyCertificate(certificateJson);
        
        Napi::Object resultObj = Napi::Object::New(env);
        resultObj.Set("verified", result.verified);
        resultObj.Set("certificateId", result.certificateId);
        resultObj.Set("devicePath", result.devicePath);
        resultObj.Set("wipeMethod", result.wipeMethod);
        resultObj.Set("nistLevel", result.nistLevel);
        resultObj.Set("compliant", result.compliant);
        resultObj.Set("error", result.error);
        resultObj.Set("timestamp", static_cast<double>(std::chrono::duration_cast<std::chrono::milliseconds>(
            result.timestamp.time_since_epoch()).count()));
        
        return resultObj;
    } catch (const std::exception& e) {
        Napi::Object result = Napi::Object::New(env);
        result.Set("verified", false);
        result.Set("error", e.what());
        return result;
    }
}

Napi::Value VerificationAPIWrapper::VerifyCertificateFromFile(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (info.Length() < 1 || !info[0].IsString()) {
        Napi::TypeError::New(env, "Expected string argument").ThrowAsJavaScriptException();
        return env.Null();
    }
    
    std::string filePath = info[0].As<Napi::String>().Utf8Value();
    
    try {
        auto result = verificationAPI->verifyCertificateFromFile(filePath);
        
        Napi::Object resultObj = Napi::Object::New(env);
        resultObj.Set("verified", result.verified);
        resultObj.Set("certificateId", result.certificateId);
        resultObj.Set("devicePath", result.devicePath);
        resultObj.Set("wipeMethod", result.wipeMethod);
        resultObj.Set("nistLevel", result.nistLevel);
        resultObj.Set("compliant", result.compliant);
        resultObj.Set("error", result.error);
        resultObj.Set("timestamp", static_cast<double>(std::chrono::duration_cast<std::chrono::milliseconds>(
            result.timestamp.time_since_epoch()).count()));
        
        return resultObj;
    } catch (const std::exception& e) {
        Napi::Object result = Napi::Object::New(env);
        result.Set("verified", false);
        result.Set("error", e.what());
        return result;
    }
}

Napi::Value VerificationAPIWrapper::GetVerificationHistory(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    try {
        auto history = verificationAPI->getVerificationHistory();
        Napi::Array historyArray = Napi::Array::New(env);
        
        for (size_t i = 0; i < history.size(); ++i) {
            const auto& record = history[i];
            Napi::Object recordObj = Napi::Object::New(env);
            
            recordObj.Set("id", record.id);
            recordObj.Set("certificateId", record.certificateId);
            recordObj.Set("verified", record.verified);
            recordObj.Set("timestamp", static_cast<double>(std::chrono::duration_cast<std::chrono::milliseconds>(
                record.timestamp.time_since_epoch()).count()));
            recordObj.Set("devicePath", record.devicePath);
            recordObj.Set("wipeMethod", record.wipeMethod);
            recordObj.Set("nistLevel", record.nistLevel);
            recordObj.Set("compliant", record.compliant);
            recordObj.Set("error", record.error);
            
            historyArray.Set(i, recordObj);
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

Napi::Value VerificationAPIWrapper::GetVerificationStatistics(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    try {
        auto stats = verificationAPI->getVerificationStatistics();
        
        Napi::Object statsObj = Napi::Object::New(env);
        statsObj.Set("totalVerifications", stats.totalVerifications);
        statsObj.Set("verifiedCount", stats.verifiedCount);
        statsObj.Set("failedCount", stats.failedCount);
        statsObj.Set("successRate", stats.successRate);
        statsObj.Set("lastVerification", static_cast<double>(std::chrono::duration_cast<std::chrono::milliseconds>(
            stats.lastVerification.time_since_epoch()).count()));
        
        Napi::Object result = Napi::Object::New(env);
        result.Set("success", true);
        result.Set("statistics", statsObj);
        
        return result;
    } catch (const std::exception& e) {
        Napi::Object result = Napi::Object::New(env);
        result.Set("success", false);
        result.Set("error", e.what());
        return result;
    }
}

Napi::Object Init(Napi::Env env, Napi::Object exports) {
    return VerificationAPIWrapper::Init(env, exports);
}

NODE_API_MODULE(verification_api_addon, Init)
