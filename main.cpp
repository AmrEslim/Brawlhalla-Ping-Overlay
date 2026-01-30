#define _WIN32_WINNT 0x0600
#include <atomic>
#include <chrono>
#include <iostream>
#include <iphlpapi.h>
#include <sstream>
#include <string>
#include <thread>
#include <tlhelp32.h>
#include <vector>
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>


#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "user32.lib")

// Globals
std::atomic<int> g_currentPing(-1);
std::string g_serverIp = "Searching...";
std::atomic<bool> g_running(true);
const char *GAME_PROCESS_NAME = "Brawlhalla.exe";

// --- ICMP Structures & Typedefs ---
typedef struct {
  UCHAR Ttl;
  UCHAR Tos;
  UCHAR Flags;
  UCHAR OptionsSize;
  PUCHAR OptionsData;
} IP_OPTION_INFORMATION_OWN, *PIP_OPTION_INFORMATION_OWN;

typedef struct {
  ULONG Address;
  ULONG Status;
  ULONG RoundTripTime;
  USHORT DataSize;
  USHORT Reserved;
  PVOID Data;
  IP_OPTION_INFORMATION_OWN Options;
} ICMP_ECHO_REPLY_OWN, *PICMP_ECHO_REPLY_OWN;

typedef HANDLE(WINAPI *pIcmpCreateFile)(VOID);
typedef BOOL(WINAPI *pIcmpCloseHandle)(HANDLE);
typedef DWORD(WINAPI *pIcmpSendEcho)(HANDLE, ULONG, LPVOID, WORD,
                                     PIP_OPTION_INFORMATION_OWN, LPVOID, DWORD,
                                     DWORD);

// --- Helpers ---

DWORD GetProcessIdByName(const std::string &processName) {
  PROCESSENTRY32 entry;
  entry.dwSize = sizeof(PROCESSENTRY32);
  HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snapshot == INVALID_HANDLE_VALUE)
    return 0;

  if (Process32First(snapshot, &entry)) {
    do {
      if (processName == entry.szExeFile) {
        CloseHandle(snapshot);
        return entry.th32ProcessID;
      }
    } while (Process32Next(snapshot, &entry));
  }
  CloseHandle(snapshot);
  return 0;
}

struct ConnectionInfo {
  std::string ip;
  int port;
};

// Returns {IP, Port}
ConnectionInfo GetProcessConnection(DWORD pid) {
  DWORD dwSize = 0;
  GetExtendedTcpTable(NULL, &dwSize, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL,
                      0);

  std::vector<BYTE> buffer(dwSize);
  PMIB_TCPTABLE_OWNER_PID pTcpTable = (PMIB_TCPTABLE_OWNER_PID)buffer.data();

  ConnectionInfo best = {"", 0};

  if (GetExtendedTcpTable(pTcpTable, &dwSize, FALSE, AF_INET,
                          TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
    for (DWORD i = 0; i < pTcpTable->dwNumEntries; i++) {
      if (pTcpTable->table[i].dwOwningPid == pid) {
        if (pTcpTable->table[i].dwState == MIB_TCP_STATE_ESTAB) {
          struct in_addr ipAddr;
          ipAddr.S_un.S_addr = (u_long)pTcpTable->table[i].dwRemoteAddr;
          int port = ntohs((u_short)pTcpTable->table[i].dwRemotePort);

          std::string ipStr = inet_ntoa(ipAddr);

          if (ipStr.find("127.0.0.1") != std::string::npos ||
              ipStr == "0.0.0.0")
            continue;

          // Exclude standard ports that are likely not the game server (Steam
          // API, Chat, etc)
          if (port == 80 || port == 443)
            continue;

          return {ipStr, port};
        }
      }
    }
  }
  return best;
}

// TCP Ping as fallback (Connect and measure time)
int TcpPing(const std::string &ip, int port) {
  SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (sock == INVALID_SOCKET)
    return -1;

  // Set timeout
  DWORD timeout = 1000;
  setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout,
             sizeof(timeout));
  setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout,
             sizeof(timeout));

  sockaddr_in addr;
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  addr.sin_addr.s_addr = inet_addr(ip.c_str());

  auto start = std::chrono::high_resolution_clock::now();
  int result = connect(sock, (struct sockaddr *)&addr, sizeof(addr));
  auto end = std::chrono::high_resolution_clock::now();

  closesocket(sock);

  if (result == 0) {
    return (int)std::chrono::duration_cast<std::chrono::milliseconds>(end -
                                                                      start)
        .count();
  }
  return -1;
}

// Standard ICMP Ping
int IcmpPing(const std::string &ipAddress) {
  if (ipAddress.empty())
    return -1;

  HMODULE hIphlpapi = LoadLibrary("iphlpapi.dll");
  if (!hIphlpapi)
    return -1;

  pIcmpCreateFile fnIcmpCreateFile =
      (pIcmpCreateFile)GetProcAddress(hIphlpapi, "IcmpCreateFile");
  pIcmpCloseHandle fnIcmpCloseHandle =
      (pIcmpCloseHandle)GetProcAddress(hIphlpapi, "IcmpCloseHandle");
  pIcmpSendEcho fnIcmpSendEcho =
      (pIcmpSendEcho)GetProcAddress(hIphlpapi, "IcmpSendEcho");

  if (!fnIcmpCreateFile || !fnIcmpCloseHandle || !fnIcmpSendEcho) {
    FreeLibrary(hIphlpapi);
    return -1;
  }

  unsigned long ipaddr = inet_addr(ipAddress.c_str());
  if (ipaddr == INADDR_NONE) {
    FreeLibrary(hIphlpapi);
    return -1;
  }

  HANDLE hIcmpFile = fnIcmpCreateFile();
  if (hIcmpFile == INVALID_HANDLE_VALUE) {
    FreeLibrary(hIphlpapi);
    return -1;
  }

  char SendData[] = "PingPayloadData";
  // Large buffer to avoid IP_BUF_TOO_SMALL (11001)
  DWORD ReplySize = 4096;
  std::vector<char> replyBuffer(ReplySize);

  DWORD dwRetVal =
      fnIcmpSendEcho(hIcmpFile, ipaddr, SendData, sizeof(SendData), NULL,
                     (LPVOID)replyBuffer.data(), ReplySize, 1000);

  int rtt = -1;
  if (dwRetVal != 0) {
    PICMP_ECHO_REPLY_OWN pEchoReply = (PICMP_ECHO_REPLY_OWN)replyBuffer.data();
    if (pEchoReply->Status == 0) {
      rtt = (int)pEchoReply->RoundTripTime;
      if (rtt == 0)
        rtt = 1;
    } else {
      // Return negative status for debugging
      rtt = -(int)pEchoReply->Status;
    }
  } else {
    rtt = -(int)GetLastError();
  }

  fnIcmpCloseHandle(hIcmpFile);
  FreeLibrary(hIphlpapi);
  return rtt;
}

// Helper: Get likely Gateway IP (x.x.x.1)
std::string GetSubnetGateway(const std::string &ip) {
  size_t lastDot = ip.find_last_of('.');
  if (lastDot != std::string::npos) {
    return ip.substr(0, lastDot) + ".1";
  }
  return "";
}

void LogicThread() {
  // Initialize Winsock for TCP Ping (Fallback of Fallback)
  WSADATA wsaData;
  WSAStartup(MAKEWORD(2, 2), &wsaData);

  while (g_running) {
    DWORD pid = GetProcessIdByName(GAME_PROCESS_NAME);
    if (pid == 0) {
      g_serverIp = "Game not found";
      g_currentPing = -1;
    } else {
      ConnectionInfo conn = GetProcessConnection(pid);
      if (!conn.ip.empty()) {
        g_serverIp = conn.ip;

        // Strategy 1: Direct ICMP Ping (Best)
        int ms = IcmpPing(conn.ip);

        // If Blocked (Timeout 11010 or Unreachable 11003)
        if (ms < 0) {
          int err = -ms;
          if (err == 11010 || err == 11003) {
            // Strategy 2: Gateway ICMP Ping (Very Good)
            // Game servers are often in containers that block Ping,
            // but their Datacenter Router (Gateway) usually replies.
            std::string gateway = GetSubnetGateway(conn.ip);
            if (!gateway.empty() && gateway != conn.ip) {
              int gateMs = IcmpPing(gateway);
              if (gateMs >= 0) {
                ms = gateMs;
              }
            }

            // Strategy 3: TCP Ping (Last Resort)
            // Only if Gateway also fails.
            // Note: TCP Connect can be slow/throttled by server DDoS
            // protection.
            if (ms < 0) {
              int tcpMs = TcpPing(conn.ip, conn.port);
              if (tcpMs != -1) {
                ms = tcpMs;
              }
            }
          }
        }
        g_currentPing = ms;
      } else {
        g_serverIp = "No Connection";
        g_currentPing = -1;
      }
    }
    std::this_thread::sleep_for(std::chrono::seconds(1));
  }
  WSACleanup();
}

LRESULT CALLBACK WindowProc(HWND hwnd, UINT uMsg, WPARAM wParam,
                            LPARAM lParam) {
  static HFONT hFont = NULL;
  switch (uMsg) {
  case WM_CREATE:
    hFont = CreateFont(20, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                       DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                       DEFAULT_QUALITY, DEFAULT_PITCH | FF_SWISS, "Segoe UI");
    return 0;

  case WM_PAINT: {
    PAINTSTRUCT ps;
    HDC hdc = BeginPaint(hwnd, &ps);

    SelectObject(hdc, hFont);
    SetBkMode(hdc, TRANSPARENT);

    std::stringstream ss;
    if (g_currentPing == -1) {
      SetTextColor(hdc, RGB(200, 200, 200));
      if (g_serverIp.length() > 20)
        ss << "Searching...";
      else
        ss << g_serverIp;
    } else if (g_currentPing < 0) {
      // Still erroring
      SetTextColor(hdc, RGB(255, 0, 255)); // Magenta for error
      ss << "Err: " << -g_currentPing;
    } else {
      if (g_currentPing < 60)
        SetTextColor(hdc, RGB(0, 255, 0));
      else if (g_currentPing < 100)
        SetTextColor(hdc, RGB(255, 255, 0));
      else
        SetTextColor(hdc, RGB(255, 0, 0));
      ss << g_currentPing << " ms";
    }

    std::string text = ss.str();

    // Shadow
    SetTextColor(hdc, RGB(0, 0, 0));
    TextOut(hdc, 11, 6, text.c_str(), (int)text.length());

    // Foreground
    if (g_currentPing > 0) {
      if (g_currentPing < 60)
        SetTextColor(hdc, RGB(0, 255, 0));
      else if (g_currentPing < 100)
        SetTextColor(hdc, RGB(255, 255, 0));
      else
        SetTextColor(hdc, RGB(255, 0, 0));
    } else if (g_currentPing < 0 && g_currentPing != -1) {
      SetTextColor(hdc, RGB(255, 0, 255));
    } else {
      SetTextColor(hdc, RGB(200, 200, 200));
    }
    TextOut(hdc, 10, 5, text.c_str(), (int)text.length());

    EndPaint(hwnd, &ps);
  }
    return 0;

  case WM_NCHITTEST:
    return HTTRANSPARENT;

  case WM_DESTROY:
    if (hFont)
      DeleteObject(hFont);
    PostQuitMessage(0);
    return 0;
  }
  return DefWindowProc(hwnd, uMsg, wParam, lParam);
}

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance,
                   LPSTR lpCmdLine, int nCmdShow) {
  const char CLASS_NAME[] = "BrawlPingOverlay";

  WNDCLASS wc = {};
  wc.lpfnWndProc = WindowProc;
  wc.hInstance = hInstance;
  wc.lpszClassName = CLASS_NAME;
  wc.hbrBackground = CreateSolidBrush(RGB(1, 1, 1));

  RegisterClass(&wc);

  int screenW = GetSystemMetrics(SM_CXSCREEN);
  int windowW = 150;
  int windowH = 40;
  int x = screenW - windowW - 20;
  int y = 20;

  HWND hwnd = CreateWindowEx(WS_EX_TOPMOST | WS_EX_LAYERED | WS_EX_TRANSPARENT |
                                 WS_EX_TOOLWINDOW,
                             CLASS_NAME, "Ping Overlay", WS_POPUP, x, y,
                             windowW, windowH, NULL, NULL, hInstance, NULL);

  if (hwnd == NULL)
    return 0;
  SetLayeredWindowAttributes(hwnd, RGB(1, 1, 1), 0, LWA_COLORKEY);
  ShowWindow(hwnd, nCmdShow);

  std::thread logic(LogicThread);
  logic.detach();

  MSG msg = {};
  while (g_running) {
    if (PeekMessage(&msg, NULL, 0, 0, PM_REMOVE)) {
      if (msg.message == WM_QUIT)
        break;
      TranslateMessage(&msg);
      DispatchMessage(&msg);
    } else {
      if (GetAsyncKeyState(VK_END) & 0x8000) {
        g_running = false;
      }
      InvalidateRect(hwnd, NULL, TRUE);
      Sleep(100);
    }
  }
  g_running = false;
  return 0;
}
