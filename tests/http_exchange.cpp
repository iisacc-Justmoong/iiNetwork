#include <iiNetwork/Http.h>
#include <iiNetwork/Server.h>
#include <future>
#include <thread>

/// Admission and cancellation never contact an endpoint in this test.
int main() {
    ii::network::HttpRequest request;
    const auto invalid=ii::network::perform_http(request);
    if(invalid.ok() || invalid.error.empty() || invalid.cancelled) return 1;
    request.url="https://invalid.invalid/";
    const auto stopped=ii::network::perform_http(request,[]{return true;});
    if(!stopped.cancelled || stopped.ok() || stopped.status!=0) return 2;
    using namespace ii::network;
    request.follow_redirects=true;
    request.proxy.type=ProxyType::disabled;
    auto refused=perform_http_to(request,IpAddress::loopback());
    if(refused.error.empty() || refused.status!=0)return 3;
    request.follow_redirects=false;
    request.proxy.type=ProxyType::system;
    if(perform_http_to(request,IpAddress::loopback()).error.empty())return 4;
    ii::runtime::EventLoop loop;
    HttpServer server(loop);
    if(!server.listen({IpAddress::loopback(),0},[](const auto& input) {
        return ServerResponse{200,{},input.headers.at("host")};
    }))return 5;
    auto authority="pinned.invalid:"+std::to_string(server.port());
    request.url="http://"+authority+"/local";
    request.proxy.type=ProxyType::disabled;
    request.timeout=std::chrono::seconds(3);
    auto task=std::async(std::launch::async,[&] {return perform_http_to(request,IpAddress::loopback());});
    while(task.wait_for(std::chrono::milliseconds(1))!=std::future_status::ready)loop.poll();
    const auto reply=task.get();
    if(!reply.ok() || reply.body!=authority || reply.primary_ip!="127.0.0.1")return 6;
    return 0;
}
