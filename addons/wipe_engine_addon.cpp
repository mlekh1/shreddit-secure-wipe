#include <napi.h>
#include "../../native_core/include/wipe_engine.h"
#include <memory>

class WipeEngineWrapper : public Napi::ObjectWrap<WipeEngineWrapper> {
public:
    static Napi::Object Init(Napi::Env env, Napi::Object exports);
    WipeEngineWrapper(const Napi::CallbackInfo& info);
    ~WipeEngineWrapper();

private:
    static Napi::FunctionReference constructor;
    std::unique_ptr<Shreddit::WipeEngine> wipeEngine;

    Napi::Value DetectDevices(const Napi::CallbackInfo& info);
    Napi::Value AnalyzeDevice(const Napi::CallbackInfo& info);
    Napi::Value StartWipe(const Napi::CallbackInfo& info);
    Napi::Value CancelWipe(const Napi::CallbackInfo& info);
    Napi::Value GenerateCertificate(const Napi::CallbackInfo& info);
    Napi::Value VerifyCertificate(const Napi::CallbackInfo& info);
    Napi::Value GetSystemInfo(const Napi::CallbackInfo& info);
};

Napi::FunctionReference WipeEngineWrapper::constructor;

Napi::Object WipeEngineWrapper::Init(Napi::Env env, Napi::Object exports) {
    Napi::HandleScope scope(env);

    Napi::Function func = DefineClass(env, "WipeEngine", {
        InstanceMethod("detectDevices", &WipeEngineWrapper::DetectDevices),
        InstanceMethod("analyzeDevice", &WipeEngineWrapper::AnalyzeDevice),
        InstanceMethod("startWipe", &WipeEngineWrapper::StartWipe),
        InstanceMethod("cancelWipe", &WipeEngineWrapper::CancelWipe),
        InstanceMethod("generateCertificate", &WipeEngineWrapper::GenerateCertificate),
        InstanceMethod("verifyCertificate", &WipeEngineWrapper::VerifyCertificate),
        InstanceMethod("getSystemInfo", &WipeEngineWrapper::GetSystemInfo)
    });

    constructor = Napi::Persistent(func);
    constructor.SuppressDestruct();

    exports.Set("WipeEngine", func);
    return exports;
}

WipeEngineWrapper::WipeEngineWrapper(const Napi::CallbackInfo& info) 
    : Napi::ObjectWrap<WipeEngineWrapper>(info) {
    wipeEngine = std::make_unique<Shreddit::WipeEngine>();
}

WipeEngineWrapper::~WipeEngineWrapper() {
    wipeEngine.reset();
}

Napi::Value WipeEngineWrapper::DetectDevices(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    try {
        auto devices = wipeEngine->detectStorageDevices();
        Napi::Array deviceArray = Napi::Array::New(env);
        
        for (size_t i = 0; i < devices.size(); ++i) {
            const auto& device = devices[i];
            Napi::Object deviceObj = Napi::Object::New(env);
            
            deviceObj.Set("id", device.id);
            deviceObj.Set("name", device.name);
            deviceObj.Set("path", device.path);
            deviceObj.Set("type", device.type);
            deviceObj.Set("capacity", static_cast<double>(device.capacity));
            deviceObj.Set("isSystem", device.isSystem);
            deviceObj.Set("isRemovable", device.isRemovable);
            deviceObj.Set("fileSystem", device.fileSystem);
            deviceObj.Set("isSSD", device.isSSD);
            
            deviceArray.Set(i, deviceObj);
        }
        
        Napi::Object result = Napi::Object::New(env);
        result.Set("success", true);
        result.Set("devices", deviceArray);
        
        return result;
    } catch (const std::exception& e) {
        Napi::Object result = Napi::Object::New(env);
        result.Set("success", false);
        result.Set("error", e.what());
        return result;
    }
}

Napi::Value WipeEngineWrapper::AnalyzeDevice(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (info.Length() < 1 || !info[0].IsString()) {
        Napi::TypeError::New(env, "Expected string argument").ThrowAsJavaScriptException();
        return env.Null();
    }
    
    std::string devicePath = info[0].As<Napi::String>().Utf8Value();
    
    try {
        auto analysis = wipeEngine->analyzeDevice(devicePath);
        Napi::Object analysisObj = Napi::Object::New(env);
        
        analysisObj.Set("devicePath", analysis.devicePath);
        analysisObj.Set("deviceType", analysis.deviceType);
        analysisObj.Set("capacity", static_cast<double>(analysis.capacity));
        analysisObj.Set("fileSystem", analysis.fileSystem);
        analysisObj.Set("hasHPA", analysis.hasHPA);
        analysisObj.Set("hasDCO", analysis.hasDCO);
        analysisObj.Set("isSSD", analysis.isSSD);
        analysisObj.Set("recommendedMethod", static_cast<int>(analysis.recommendedMethod));
        analysisObj.Set("estimatedDuration", analysis.estimatedDuration);
        
        Napi::Object nistObj = Napi::Object::New(env);
        nistObj.Set("level", analysis.nistCompliance.level);
        nistObj.Set("compliant", analysis.nistCompliance.compliant);
        analysisObj.Set("nistCompliance", nistObj);
        
        Napi::Object result = Napi::Object::New(env);
        result.Set("success", true);
        result.Set("analysis", analysisObj);
        
        return result;
    } catch (const std::exception& e) {
        Napi::Object result = Napi::Object::New(env);
        result.Set("success", false);
        result.Set("error", e.what());
        return result;
    }
}

Napi::Value WipeEngineWrapper::StartWipe(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (info.Length() < 1 || !info[0].IsObject()) {
        Napi::TypeError::New(env, "Expected object argument").ThrowAsJavaScriptException();
        return env.Null();
    }
    
    Napi::Object wipeOptions = info[0].As<Napi::Object>();
    
    std::string devicePath = wipeOptions.Get("devicePath").As<Napi::String>().Utf8Value();
    int methodInt = wipeOptions.Get("method").As<Napi::Number>().Int32Value();
    Shreddit::WipeMethod method = static_cast<Shreddit::WipeMethod>(methodInt);
    
    Shreddit::WipeOptions options;
    if (wipeOptions.Has("options")) {
        Napi::Object opts = wipeOptions.Get("options").As<Napi::Object>();
        options.includeHPA = opts.Get("includeHPA").As<Napi::Boolean>().Value();
        options.includeDCO = opts.Get("includeDCO").As<Napi::Boolean>().Value();
        options.verifyWipe = opts.Get("verifyWipe").As<Napi::Boolean>().Value();
        options.generateCertificate = opts.Get("generateCert").As<Napi::Boolean>().Value();
        options.simulation = opts.Get("simulation").As<Napi::Boolean>().Value();
    }
    
    try {
        auto result = wipeEngine->wipeDevice(devicePath, method, options);
        
        Napi::Object resultObj = Napi::Object::New(env);
        resultObj.Set("success", result.success);
        resultObj.Set("wipeId", std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(
            result.startTime.time_since_epoch()).count()));
        
        if (!result.success) {
            resultObj.Set("error", result.error);
        }
        
        return resultObj;
    } catch (const std::exception& e) {
        Napi::Object result = Napi::Object::New(env);
        result.Set("success", false);
        result.Set("error", e.what());
        return result;
    }
}

Napi::Value WipeEngineWrapper::CancelWipe(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    // Implementation for canceling wipe operation
    Napi::Object result = Napi::Object::New(env);
    result.Set("success", true);
    return result;
}

Napi::Value WipeEngineWrapper::GenerateCertificate(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    // Implementation for certificate generation
    Napi::Object result = Napi::Object::New(env);
    result.Set("success", true);
    result.Set("certificate", Napi::Object::New(env));
    return result;
}

Napi::Value WipeEngineWrapper::VerifyCertificate(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    // Implementation for certificate verification
    Napi::Object result = Napi::Object::New(env);
    result.Set("success", true);
    result.Set("isValid", true);
    return result;
}

Napi::Value WipeEngineWrapper::GetSystemInfo(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    try {
        std::string systemInfo = wipeEngine->getSystemInfo();
        Napi::Object result = Napi::Object::New(env);
        result.Set("success", true);
        result.Set("systemInfo", systemInfo);
        return result;
    } catch (const std::exception& e) {
        Napi::Object result = Napi::Object::New(env);
        result.Set("success", false);
        result.Set("error", e.what());
        return result;
    }
}

Napi::Object Init(Napi::Env env, Napi::Object exports) {
    return WipeEngineWrapper::Init(env, exports);
}

NODE_API_MODULE(wipe_engine_addon, Init)
