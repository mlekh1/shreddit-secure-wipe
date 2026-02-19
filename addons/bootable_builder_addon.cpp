#include <napi.h>
#include "../../bootable_system/include/bootable_builder.h"
#include <memory>

class BootableBuilderWrapper : public Napi::ObjectWrap<BootableBuilderWrapper> {
public:
    static Napi::Object Init(Napi::Env env, Napi::Object exports);
    BootableBuilderWrapper(const Napi::CallbackInfo& info);
    ~BootableBuilderWrapper();

private:
    static Napi::FunctionReference constructor;
    std::unique_ptr<Shreddit::BootableBuilder> bootableBuilder;

    Napi::Value CreateBootableISO(const Napi::CallbackInfo& info);
    Napi::Value CreateBootableUSB(const Napi::CallbackInfo& info);
};

Napi::FunctionReference BootableBuilderWrapper::constructor;

Napi::Object BootableBuilderWrapper::Init(Napi::Env env, Napi::Object exports) {
    Napi::HandleScope scope(env);

    Napi::Function func = DefineClass(env, "BootableBuilder", {
        InstanceMethod("createBootableISO", &BootableBuilderWrapper::CreateBootableISO),
        InstanceMethod("createBootableUSB", &BootableBuilderWrapper::CreateBootableUSB)
    });

    constructor = Napi::Persistent(func);
    constructor.SuppressDestruct();

    exports.Set("BootableBuilder", func);
    return exports;
}

BootableBuilderWrapper::BootableBuilderWrapper(const Napi::CallbackInfo& info) 
    : Napi::ObjectWrap<BootableBuilderWrapper>(info) {
    bootableBuilder = std::make_unique<Shreddit::BootableBuilder>();
}

BootableBuilderWrapper::~BootableBuilderWrapper() {
    bootableBuilder.reset();
}

Napi::Value BootableBuilderWrapper::CreateBootableISO(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (info.Length() < 1 || !info[0].IsObject()) {
        Napi::TypeError::New(env, "Expected object argument").ThrowAsJavaScriptException();
        return env.Null();
    }
    
    Napi::Object optionsObj = info[0].As<Napi::Object>();
    
    try {
        // Create BootableOptions from JavaScript object
        Shreddit::BootableOptions options;
        
        if (optionsObj.Has("outputPath")) {
            options.outputPath = optionsObj.Get("outputPath").As<Napi::String>().Utf8Value();
        }
        if (optionsObj.Has("autoStart")) {
            options.autoStart = optionsObj.Get("autoStart").As<Napi::Boolean>().Value();
        }
        if (optionsObj.Has("safeMode")) {
            options.safeMode = optionsObj.Get("safeMode").As<Napi::Boolean>().Value();
        }
        if (optionsObj.Has("debugMode")) {
            options.debugMode = optionsObj.Get("debugMode").As<Napi::Boolean>().Value();
        }
        if (optionsObj.Has("defaultMethod")) {
            options.defaultMethod = optionsObj.Get("defaultMethod").As<Napi::String>().Utf8Value();
        }
        if (optionsObj.Has("simulationMode")) {
            options.simulationMode = optionsObj.Get("simulationMode").As<Napi::Boolean>().Value();
        }
        if (optionsObj.Has("verifyWipe")) {
            options.verifyWipe = optionsObj.Get("verifyWipe").As<Napi::Boolean>().Value();
        }
        if (optionsObj.Has("generateCertificate")) {
            options.generateCertificate = optionsObj.Get("generateCertificate").As<Napi::Boolean>().Value();
        }
        if (optionsObj.Has("nistCompliance")) {
            options.nistCompliance = optionsObj.Get("nistCompliance").As<Napi::Boolean>().Value();
        }
        if (optionsObj.Has("nistLevel")) {
            options.nistLevel = optionsObj.Get("nistLevel").As<Napi::String>().Utf8Value();
        }
        if (optionsObj.Has("logLevel")) {
            options.logLevel = optionsObj.Get("logLevel").As<Napi::String>().Utf8Value();
        }
        if (optionsObj.Has("networkEnabled")) {
            options.networkEnabled = optionsObj.Get("networkEnabled").As<Napi::Boolean>().Value();
        }
        if (optionsObj.Has("verificationServer")) {
            options.verificationServer = optionsObj.Get("verificationServer").As<Napi::String>().Utf8Value();
        }
        if (optionsObj.Has("includeCertificates")) {
            options.includeCertificates = optionsObj.Get("includeCertificates").As<Napi::Boolean>().Value();
        }
        
        std::string isoPath = bootableBuilder->createBootableISO(options);
        
        Napi::Object result = Napi::Object::New(env);
        result.Set("success", true);
        result.Set("isoPath", isoPath);
        
        return result;
    } catch (const std::exception& e) {
        Napi::Object result = Napi::Object::New(env);
        result.Set("success", false);
        result.Set("error", e.what());
        return result;
    }
}

Napi::Value BootableBuilderWrapper::CreateBootableUSB(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (info.Length() < 2 || !info[0].IsString() || !info[1].IsObject()) {
        Napi::TypeError::New(env, "Expected string and object arguments").ThrowAsJavaScriptException();
        return env.Null();
    }
    
    std::string devicePath = info[0].As<Napi::String>().Utf8Value();
    Napi::Object optionsObj = info[1].As<Napi::Object>();
    
    try {
        // Create BootableOptions from JavaScript object
        Shreddit::BootableOptions options;
        
        if (optionsObj.Has("outputPath")) {
            options.outputPath = optionsObj.Get("outputPath").As<Napi::String>().Utf8Value();
        }
        if (optionsObj.Has("autoStart")) {
            options.autoStart = optionsObj.Get("autoStart").As<Napi::Boolean>().Value();
        }
        if (optionsObj.Has("safeMode")) {
            options.safeMode = optionsObj.Get("safeMode").As<Napi::Boolean>().Value();
        }
        if (optionsObj.Has("debugMode")) {
            options.debugMode = optionsObj.Get("debugMode").As<Napi::Boolean>().Value();
        }
        if (optionsObj.Has("defaultMethod")) {
            options.defaultMethod = optionsObj.Get("defaultMethod").As<Napi::String>().Utf8Value();
        }
        if (optionsObj.Has("simulationMode")) {
            options.simulationMode = optionsObj.Get("simulationMode").As<Napi::Boolean>().Value();
        }
        if (optionsObj.Has("verifyWipe")) {
            options.verifyWipe = optionsObj.Get("verifyWipe").As<Napi::Boolean>().Value();
        }
        if (optionsObj.Has("generateCertificate")) {
            options.generateCertificate = optionsObj.Get("generateCertificate").As<Napi::Boolean>().Value();
        }
        if (optionsObj.Has("nistCompliance")) {
            options.nistCompliance = optionsObj.Get("nistCompliance").As<Napi::Boolean>().Value();
        }
        if (optionsObj.Has("nistLevel")) {
            options.nistLevel = optionsObj.Get("nistLevel").As<Napi::String>().Utf8Value();
        }
        if (optionsObj.Has("logLevel")) {
            options.logLevel = optionsObj.Get("logLevel").As<Napi::String>().Utf8Value();
        }
        if (optionsObj.Has("networkEnabled")) {
            options.networkEnabled = optionsObj.Get("networkEnabled").As<Napi::Boolean>().Value();
        }
        if (optionsObj.Has("verificationServer")) {
            options.verificationServer = optionsObj.Get("verificationServer").As<Napi::String>().Utf8Value();
        }
        if (optionsObj.Has("includeCertificates")) {
            options.includeCertificates = optionsObj.Get("includeCertificates").As<Napi::Boolean>().Value();
        }
        
        std::string usbPath = bootableBuilder->createBootableUSB(devicePath, options);
        
        Napi::Object result = Napi::Object::New(env);
        result.Set("success", true);
        result.Set("usbPath", usbPath);
        
        return result;
    } catch (const std::exception& e) {
        Napi::Object result = Napi::Object::New(env);
        result.Set("success", false);
        result.Set("error", e.what());
        return result;
    }
}

Napi::Object Init(Napi::Env env, Napi::Object exports) {
    return BootableBuilderWrapper::Init(env, exports);
}

NODE_API_MODULE(bootable_builder_addon, Init)
