#include "OpenVerifyStatProbers.hh"

#include <curl/curl.h>

#include <atomic>
#include <condition_variable>
#include <cstdlib>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

#include "XProtocol/XProtocol.hh"
#include "XrdCl/XrdClFileSystem.hh"

namespace {

using Answer = OpenVerifyStatAnswer;
using Done = OpenVerifyStatProber::Done;

constexpr int kMaxRedirects = 5;
constexpr long kConnectionsPerHost = 4;
// A new TLS connection costs some milliseconds of CPU. A broadcast needs one per site and one per data
// server, so keep them all. With too few, the threads only do handshakes and the stats time out.
constexpr long kIdleConnections = 1000;
constexpr size_t kHttpThreads = 4;

class RootProber {
   public:
    RootProber(const OpenVerifyStatCredentials& credentials, int timeout) : m_timeout(timeout) {
        if (!credentials.cert.empty() && !credentials.key.empty()) {
            m_cgi = "?xrd.gsiusrcrt=" + credentials.cert + "&xrd.gsiusrkey=" + credentials.key;
        }
    }

    ~RootProber() {
        std::unique_lock<std::mutex> lock(m_mutex);
        m_idle.wait(lock, [this] { return m_pending == 0; });
    }

    void Stat(const std::string& pfn, Done done) {
        const XrdCl::URL url(pfn);
        if (!url.IsValid()) return done(Answer::Error);
        XrdCl::FileSystem* fs = nullptr;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            auto& slot = m_hosts[url.GetHostId()];
            if (!slot)
                slot = std::make_unique<XrdCl::FileSystem>(XrdCl::URL("root://" + url.GetHostId() + "/" + m_cgi));
            fs = slot.get();
            ++m_pending;
        }
        auto handler = std::make_unique<Handler>(*this, std::move(done));
        const auto status = fs->Stat(url.GetPath(), handler.get(), static_cast<uint16_t>(m_timeout));
        if (status.IsOK()) {
            handler.release();  // deletes itself
        } else {
            handler->Finish(FromError(status));
        }
    }

   private:
    static Answer FromError(const XrdCl::XRootDStatus& status) {
        switch (status.code) {
            case XrdCl::errErrorResponse:
                return status.errNo == kXR_NotFound        ? Answer::Absent
                       : status.errNo == kXR_NotAuthorized ? Answer::Refused
                                                           : Answer::Error;
            case XrdCl::errInvalidResponse:
            case XrdCl::errInvalidRedirectURL:
            case XrdCl::errRedirectLimit:
                return Answer::Error;
            // Also a failed login: the site cannot answer, and a new login for every file is expensive.
            default:
                return Answer::NoReply;
        }
    }

    class Handler : public XrdCl::ResponseHandler {
       public:
        Handler(RootProber& prober, Done done) : m_prober(prober), m_done(std::move(done)) {}

        void HandleResponse(XrdCl::XRootDStatus* status, XrdCl::AnyObject* response) override {
            const std::unique_ptr<Handler> self(this);
            const std::unique_ptr<XrdCl::XRootDStatus> st(status);
            const std::unique_ptr<XrdCl::AnyObject> body(response);
            if (st->IsOK()) {
                XrdCl::StatInfo* info = nullptr;
                if (body) body->Get(info);
                return Finish(info && info->TestFlags(XrdCl::StatInfo::IsDir) ? Answer::Directory : Answer::Found);
            }
            Finish(FromError(*st));
        }

        void Finish(Answer answer) {
            m_done(answer);
            std::lock_guard<std::mutex> lock(m_prober.m_mutex);
            if (--m_prober.m_pending == 0) m_prober.m_idle.notify_all();
        }

       private:
        RootProber& m_prober;
        Done m_done;
    };

    const int m_timeout;
    std::string m_cgi;
    std::mutex m_mutex;
    std::condition_variable m_idle;
    size_t m_pending{0};
    std::unordered_map<std::string, std::unique_ptr<XrdCl::FileSystem>> m_hosts;
};

size_t Discard(char*, size_t size, size_t count, void*) { return size * count; }

// One thread runs many requests, so a broadcast does not need a thread per site.
class HttpLoop {
   public:
    HttpLoop(const OpenVerifyStatCredentials& credentials, int timeout)
        : m_cert(credentials.cert), m_key(credentials.key), m_ca_dir(credentials.ca_dir), m_timeout(timeout) {
        const char* proxy = std::getenv("X509_USER_PROXY");
        if (m_cert.empty() && proxy) m_cert = m_key = proxy;
        curl_global_init(CURL_GLOBAL_ALL);
        m_multi = curl_multi_init();
        if (!m_multi) return;
        curl_multi_setopt(m_multi, CURLMOPT_MAX_HOST_CONNECTIONS, kConnectionsPerHost);
        curl_multi_setopt(m_multi, CURLMOPT_MAXCONNECTS, kIdleConnections / static_cast<long>(kHttpThreads));
        m_thread = std::thread([this] { Run(); });
    }

    ~HttpLoop() {
        m_stop = true;
        if (m_multi) curl_multi_wakeup(m_multi);
        if (m_thread.joinable()) m_thread.join();
        if (m_multi) curl_multi_cleanup(m_multi);
    }

    void Stat(const std::string& pfn, Done done) {
        // Rucio calls the protocol davs, also in the rules that give a full URL. curl calls it https.
        if (!m_multi || pfn.rfind("davs://", 0) != 0) return done(Answer::Error);
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_queue.push_back({"https" + pfn.substr(4), std::move(done)});
        }
        curl_multi_wakeup(m_multi);
    }

   private:
    struct Request {
        std::string url;
        Done done;
        int redirects{0};
    };

    void Start(Request request) {
        CURL* easy = curl_easy_init();
        if (!easy) return request.done(Answer::Error);
        curl_easy_setopt(easy, CURLOPT_URL, request.url.c_str());
        curl_easy_setopt(easy, CURLOPT_NOBODY, 1L);
        curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L);
        curl_easy_setopt(easy, CURLOPT_TIMEOUT, static_cast<long>(m_timeout));
        curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, Discard);
        if (!m_cert.empty()) curl_easy_setopt(easy, CURLOPT_SSLCERT, m_cert.c_str());
        if (!m_key.empty()) curl_easy_setopt(easy, CURLOPT_SSLKEY, m_key.c_str());
        if (!m_ca_dir.empty()) curl_easy_setopt(easy, CURLOPT_CAPATH, m_ca_dir.c_str());
        if (curl_multi_add_handle(m_multi, easy) != CURLM_OK) {
            curl_easy_cleanup(easy);
            return request.done(Answer::Error);
        }
        m_active.emplace(easy, std::move(request));
    }

    void Finish(CURL* easy, CURLcode code) {
        long status = 0;
        char* target = nullptr;
        curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &status);
        curl_easy_getinfo(easy, CURLINFO_REDIRECT_URL, &target);
        const std::string next = target ? target : "";
        auto node = m_active.extract(easy);
        curl_multi_remove_handle(m_multi, easy);
        curl_easy_cleanup(easy);
        Request request = std::move(node.mapped());
        // curl does not send the client certificate to another host when it follows a redirect itself.
        // The data server then answers 403. A new request sends it. Never over cleartext.
        if (code == CURLE_OK && status / 100 == 3 && next.rfind("https://", 0) == 0 &&
            request.redirects < kMaxRedirects) {
            request.url = next;
            ++request.redirects;
            return Start(std::move(request));
        }
        request.done(code == CURLE_OK ? OpenVerifyHttpStatAnswer(status) : Answer::NoReply);
    }

    void Run() {
        while (!m_stop) {
            std::deque<Request> queue;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                queue.swap(m_queue);
            }
            for (auto& request : queue) Start(std::move(request));
            int running = 0;
            curl_multi_perform(m_multi, &running);
            int left = 0;
            while (const CURLMsg* message = curl_multi_info_read(m_multi, &left)) {
                if (message->msg == CURLMSG_DONE) Finish(message->easy_handle, message->data.result);
            }
            curl_multi_poll(m_multi, nullptr, 0, 1000, nullptr);
        }
        for (auto& [easy, request] : m_active) {
            curl_multi_remove_handle(m_multi, easy);
            curl_easy_cleanup(easy);
            request.done(Answer::NoReply);
        }
        std::lock_guard<std::mutex> lock(m_mutex);
        for (auto& request : m_queue) request.done(Answer::NoReply);
    }

    std::string m_cert;
    std::string m_key;
    const std::string m_ca_dir;
    const int m_timeout;
    CURLM* m_multi{nullptr};
    std::atomic<bool> m_stop{false};
    std::mutex m_mutex;
    std::deque<Request> m_queue;
    std::unordered_map<CURL*, Request> m_active;  // only used by the thread
    std::thread m_thread;
};

// Splits the sites over some threads. A site stays with its thread, which has the connections to it.
class HttpProber {
   public:
    HttpProber(const OpenVerifyStatCredentials& credentials, int timeout) {
        for (size_t i = 0; i < kHttpThreads; ++i) m_loops.push_back(std::make_unique<HttpLoop>(credentials, timeout));
    }

    void Stat(const std::string& pfn, Done done) {
        const auto start = pfn.find("://") + 3;
        const auto host = std::string_view(pfn).substr(start, pfn.find('/', start) - start);
        m_loops[std::hash<std::string_view>{}(host) % m_loops.size()]->Stat(pfn, std::move(done));
    }

   private:
    std::vector<std::unique_ptr<HttpLoop>> m_loops;
};

class NetworkProber : public OpenVerifyStatProber {
   public:
    NetworkProber(const OpenVerifyStatCredentials& credentials, int timeout)
        : m_root(credentials, timeout), m_http(credentials, timeout) {}

    void Stat(const std::string& pfn, bool davs, Done done) override {
        if (davs) {
            m_http.Stat(pfn, std::move(done));
        } else {
            m_root.Stat(pfn, std::move(done));
        }
    }

   private:
    RootProber m_root;
    HttpProber m_http;
};

}  // namespace

OpenVerifyStatAnswer OpenVerifyHttpStatAnswer(long status) {
    if (status / 100 == 2) return Answer::Found;
    if (status == 404 || status == 410) return Answer::Absent;
    if (status == 401 || status == 403) return Answer::Refused;
    return Answer::Error;
}

std::unique_ptr<OpenVerifyStatProber> OpenVerifyMakeStatProber(OpenVerifyStatCredentials credentials,
                                                               int timeout_seconds) {
    return std::make_unique<NetworkProber>(credentials, timeout_seconds);
}
