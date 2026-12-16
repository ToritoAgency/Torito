#include <gtest/gtest.h>
#include <torito/System/WindowsSystem.hpp>
#include <torito/System/Process/WindowsProcess.hpp>
#include <nlohmann/json.hpp>

/**
 * @namespace
 * @brief Test helpers and fixtures with internal linkage.
 */
namespace {

/**
 * @struct Case
 * @brief Expected behavior for an API call.
 */
struct Case {
    const char* name; ///< API name.
    unsigned argc; ///< Argument count.
    const char* log; ///< Expected hook log.
    int category; ///< Expected event category.
    const char* telemetry; ///< Expected telemetry description.
    const char* detail; ///< Expected telemetry details.
    uint32_t written; ///< Expected output value.
};
const Case cases[] = {
 {"FtpPutFileA", 5, "wininet stub -> TRUE", 0, "", "", 0xa5a5a5a5},
 {"InternetConfirmZoneCrossingA", 4, "wininet stub -> TRUE", 0, "", "", 0xa5a5a5a5},
 {"InternetConfirmZoneCrossingW", 4, "wininet stub -> TRUE", 0, "", "", 0xa5a5a5a5},
 {"HttpAddRequestHeaders", 4, "HttpAddRequestHeaders(hRequest: 0x1234, headers: \"\") -> TRUE", 0, "", "", 0xa5a5a5a5},
 {"HttpAddRequestHeadersA", 4, "HttpAddRequestHeaders(hRequest: 0x1234, headers: \"\") -> TRUE", 0, "", "", 0xa5a5a5a5},
 {"HttpAddRequestHeadersW", 4, "HttpAddRequestHeaders(hRequest: 0x1234, headers: \"\") -> TRUE", 0, "", "", 0xa5a5a5a5},
 {"HttpEndRequestA", 4, "HttpEndRequest(hRequest: 0x1234) -> TRUE (stub)", 0, "", "", 0xa5a5a5a5},
 {"HttpEndRequestW", 4, "HttpEndRequest(hRequest: 0x1234) -> TRUE (stub)", 0, "", "", 0xa5a5a5a5},
 {"HttpSendRequestExA", 5, "HttpSendRequestEx(hRequest: 0x1234) -> TRUE (stub)", CATEGORY_NETWORK, "", "", 0xa5a5a5a5},
 {"HttpSendRequestExW", 5, "HttpSendRequestEx(hRequest: 0x1234) -> TRUE (stub)", CATEGORY_NETWORK, "", "", 0xa5a5a5a5},
 {"HttpSendRequestA", 5, "HttpSendRequestA(hRequest: 0x1234, headers: \"\") -> TRUE (stub)", CATEGORY_NETWORK, "HttpSendRequestA hRequest=0x1234", R"({"api":"HttpSendRequestA","headers":""})", 0xa5a5a5a5},
 {"HttpSendRequestW", 5, "HttpSendRequestW(hRequest: 0x1234) -> TRUE (stub)", CATEGORY_NETWORK, "HttpSendRequestW hRequest=0x1234", R"({"api":"HttpSendRequestW"})", 0xa5a5a5a5},
 {"InternetCloseHandle", 1, "InternetCloseHandle(hInternet: 0x1234) -> TRUE", 0, "", "", 0xa5a5a5a5},
 {"InternetGetConnectedState", 2, "InternetGetConnectedState() -> FALSE (not connected)", CATEGORY_NETWORK, "", "", 0xa5a5a5a5},
 {"InternetSetOptionA", 4, "InternetSetOptionA(hInternet: 0x1234, dwOption: 0) -> TRUE (stub)", 0, "", "", 0xa5a5a5a5},
 {"InternetReadFile", 4, "InternetReadFile(hFile: 0x1234, dwBytesToRead: 7) -> TRUE, 0 bytes", CATEGORY_NETWORK, "InternetReadFile 7 bytes", R"({"api":"InternetReadFile","handle":4660,"requested":7})", 0},
 {"InternetWriteFile", 4, "InternetWriteFile(hFile: 0x1234, dwBytes: 7) -> TRUE (stub)", CATEGORY_NETWORK, "InternetWriteFile 7 bytes", R"({"api":"InternetWriteFile","handle":4660,"size":7})", 7},
 {"InternetReadFileExA", 4, "InternetReadFileExA(hFile: 0x1234) -> TRUE, stub", CATEGORY_NETWORK, "", "", 0xa5a5a5a5},
 {"InternetCrackUrlA", 4, "InternetCrackUrlA(url: \"\") -> TRUE (stub)", 0, "", "", 0xa5a5a5a5},
 {"InternetCrackUrlW", 4, "InternetCrackUrlW(url: \"\") -> TRUE (stub)", 0, "", "", 0xa5a5a5a5},
};

/**
 * @brief Check a WinINet call against its expected state and events.
 * @param is64 Whether the guest is 64-bit.
 * @param c Expected call behavior.
 */
void Check(bool is64, const Case& c) {
 WindowsSystem system(SystemInfo('C', {}, {}, true)); WindowsProcess p(&system, is64, 123, 0, false); p.SetupContext(p.processInfo.config.context);
 auto* e=p.GetEngine(); e->AllocateMemory(0x200000,0x3000,UC_PROT_ALL); e->AllocateMemory(0x300000,0x1000,UC_PROT_READ); p.SetupDispatcher();
 auto& h=is64?p.processInfo.hookInfo64:p.processInfo.hookInfo32; auto it=system.systemCodeHooks.find(std::string("wininet!")+c.name); CodeHookCallback builtin; if(it!=system.systemCodeHooks.end()) builtin=it->second;
 h.fastLookup[0x300000]={builtin,"wininet",c.name}; p.functionStackSizeScanned[std::string("wininet!")+c.name]=c.argc*4;
 e->WriteRegister(p.GetModeRegister(RegId::SP),uint64_t{0x201000}); if(is64)e->WriteMemory<uint64_t>(0x201000,0x200000); else e->WriteMemory<uint32_t>(0x201000,0x200000);
 for(unsigned i=0;i<c.argc;i++) p.SetFunctionArgument(i,i==0 && std::string(c.name).find("InternetCrackUrl")!=0?0x1234:i==2 && (std::string(c.name)=="InternetReadFile" || std::string(c.name)=="InternetWriteFile")?7:i==3 && (std::string(c.name)=="InternetReadFile" || std::string(c.name)=="InternetWriteFile")?0x202000:0);
 e->WriteMemory<uint32_t>(0x202000,0xa5a5a5a5); std::vector<std::string> logs, tel; std::vector<int> cats; std::vector<nlohmann::json> details;
 system.FlushPendingLogEvents(); system.eventCallback=[&](const ToritoEvent& ev){if(ev.type==EVENT_API_HOOK){logs.emplace_back(ev.description); cats.push_back(ev.category);} if(ev.type==EVENT_TELEMETRY){tel.emplace_back(ev.description); details.push_back(nlohmann::json::parse(ev.detail)); EXPECT_EQ(ev.category,CATEGORY_NETWORK);}};
 try {e->Start(0x300000,0);} catch(const UnicornEngineException&) {} system.FlushPendingLogEvents();
 EXPECT_EQ(e->ReadRegister<uint64_t>(p.GetModeRegister(RegId::AX)),std::string(c.name)=="InternetGetConnectedState"?0u:1u); EXPECT_EQ(e->ReadRegister<uint64_t>(p.GetModeRegister(RegId::SP)),is64?0x201008u:0x201004u+c.argc*4); EXPECT_EQ(e->ReadMemory<uint32_t>(0x202000),c.written);
 ASSERT_EQ(logs.size(),1u); EXPECT_EQ(logs[0],c.log); EXPECT_EQ(cats[0],c.category); if(*c.telemetry){ASSERT_EQ(tel.size(),1u); EXPECT_EQ(tel[0],c.telemetry); EXPECT_EQ(details[0],nlohmann::json::parse(c.detail));} else EXPECT_TRUE(tel.empty());
}
}
TEST(WininetHooks, X86) { for(const auto& c:cases){SCOPED_TRACE(c.name); Check(false,c);} }
TEST(WininetHooks, X64) { for(const auto& c:cases){SCOPED_TRACE(c.name); Check(true,c);} }
