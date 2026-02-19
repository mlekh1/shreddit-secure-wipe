#include <napi.h>
#include "../../native_core/include/wipe_engine.h"

Napi::String Test(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    return Napi::String::New(env, "Header include test");
}

Napi::Object Init(Napi::Env env, Napi::Object exports) {
    exports.Set(Napi::String::New(env, "test"), Napi::Function::New(env, Test));
    return exports;
}

NODE_API_MODULE(simple_test_addon, Init)
