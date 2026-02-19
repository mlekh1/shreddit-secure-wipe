#pragma once

#include <node_api.h>
#include <string>
#include <vector>

// Node.js addon functions
napi_value DetectDevices(napi_env env, napi_callback_info info);
napi_value AnalyzeDevice(napi_env env, napi_callback_info info);
napi_value StartWipe(napi_env env, napi_callback_info info);
napi_value CancelWipe(napi_env env, napi_callback_info info);
napi_value VerifyWipe(napi_env env, napi_callback_info info);
napi_value GetSystemInfo(napi_env env, napi_callback_info info);

// Utility functions
napi_value CreateDeviceInfoObject(napi_env env, const Shreddit::DeviceInfo& device);
napi_value CreateWipeResultObject(napi_env env, const Shreddit::WipeResult& result);
napi_value CreateErrorObject(napi_env env, const std::string& message);

// Module initialization
napi_value Init(napi_env env, napi_value exports);
