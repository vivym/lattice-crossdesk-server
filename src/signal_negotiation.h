/*
 * @Author: DI JUNKUN
 * @Date: 2025-06-26
 * Copyright (c) 2025 by DI JUNKUN, All Rights Reserved.
 */

#ifndef _SIGNAL_NEGOTIATION_H_
#define _SIGNAL_NEGOTIATION_H_

#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <nlohmann/json.hpp>
#include <string>
#include <unordered_map>

#include "device_auth_limiter.h"
#include "device_db_manager.h"
#include "ice_server_config_issuer.h"
#include "ticket_verifier.h"
#include "transmission_manager.h"
#include "turn_credentials.h"

using nlohmann::json;
class SessionRecovery;

class SignalNegotiation {
 public:
  // Run computation on a credential worker; run its returned continuation on
  // the application worker after checking that the connection is still alive.
  using CredentialWork = std::function<std::function<void()>()>;
  // Admission is invoked only with a reserved execution slot, never on enqueue.
  // Expiry sends the original protocol's failure response for legacy clients.
  using CredentialDispatch = std::function<bool(
      CredentialWork, std::function<int()>, std::function<void()>)>;
  SignalNegotiation(
      std::shared_ptr<TransmissionManager> transmission_manager,
      DeviceDBManager* device_db,
      std::shared_ptr<TurnCredentialIssuer> turn_credential_issuer = nullptr,
      std::shared_ptr<IceServerConfigIssuer> ice_config_issuer = nullptr,
      std::shared_ptr<DeviceAuthLimiter> device_auth_limiter = nullptr,
      size_t source_credential_limit = 60);
  ~SignalNegotiation();

  void SetSendMsgCallback(
      std::function<void(websocketpp::connection_hdl, json)> send_msg) {
    send_msg_ = send_msg;
  }

  // Returns true for synchronous success. With a dispatcher, success is
  // reported by on_login after binding, never when work is merely queued.
  bool login_user(websocketpp::connection_hdl hdl, const json& j,
                  const std::string& source_address = "",
                  const CredentialDispatch& dispatch = {},
                  std::function<void()> on_login = {});
  bool leave_transmission(websocketpp::connection_hdl hdl, const json& j);
  bool disconnect_peer(websocketpp::connection_hdl hdl, const json& j);
  bool query_user_id_list(websocketpp::connection_hdl hdl, const json& j,
                          const std::string& source_address = "",
                          const CredentialDispatch& dispatch = {});
  bool join_transmission(websocketpp::connection_hdl hdl, const json& j,
                         const std::string& source_address = "",
                         const CredentialDispatch& dispatch = {});
  // bridge host 注册/注销 rendezvous（bridge-ticket.md §4.2）：
  //   register_bridge_transmission   {type, ticket(C2), cnf_sig, cnf_ts}
  //   unregister_bridge_transmission {type, transmission_id}
  // 注册成功后 host 被绑定到该 rendezvous 的 transmission，C1 join 校验
  // （§3.4 #11/#12）与 join 上下文转发（§3.4 末）随后生效；注销/连接断开/
  // 定期 tick 都会清理注册。旧直连（aud=crossdesk-host）路径不受影响。
  bool register_bridge_transmission(websocketpp::connection_hdl hdl,
                                    const json& j,
                                    const std::string& source_address = "",
                                    const CredentialDispatch& dispatch = {});
  bool unregister_bridge_transmission(websocketpp::connection_hdl hdl,
                                      const json& j);
  void TickJoinDeliveries(const std::function<void(websocketpp::connection_hdl)>& probe);
  void ForgetSignalingHandle(websocketpp::connection_hdl hdl);
  bool FirstFrame(websocketpp::connection_hdl guest, const json& report);
  void LogDeliveryDiagnostics();
  bool JoinReceipt(websocketpp::connection_hdl host, const json& receipt);
  bool offer(websocketpp::connection_hdl hdl, const json& j);
  bool session_route(websocketpp::connection_hdl hdl, const json& j);
  bool answer(websocketpp::connection_hdl hdl, const json& j);
  bool new_candidate(websocketpp::connection_hdl hdl, const json& j);
  bool new_candidate_mid(websocketpp::connection_hdl hdl, const json& j);
  bool change_password(websocketpp::connection_hdl hdl, const json& j,
                       const std::string& source_address = "",
                       const CredentialDispatch& dispatch = {});
  bool turn_credentials(websocketpp::connection_hdl hdl, const json& j);
  bool client_info(websocketpp::connection_hdl hdl, const json& j);
  bool revoke_reconnect_credential(websocketpp::connection_hdl hdl);
  void OnTemporaryControllerDisconnect(const std::string& user_id);
  void ForgetPasswordChangeResults(const std::string& device_id);
  void SetSessionRecovery(SessionRecovery* recovery) { recovery_ = recovery; }
  std::shared_ptr<DeviceAuthLimiter> AuthLimiter() const { return device_auth_limiter_; }

 private:
  struct PasswordChangeResult {
    std::string password_fingerprint;
    json response;
  };

  // 已验签的 join 上下文：bridge C1 路径下随 user_join_transmission 转发给
  // bridge host 做二次绑定校验（bridge-ticket.md §3.4 末、§3.5 数据源 B）；
  // hop A 的 C3 路径下随 user_join_transmission 转发给容器 host 做 C4 admission
  // 校验（§5.2/§6.4）。bridge_row 只在 C3 join 携带了 `bridge` 行时非空，且
  // 由服务端用已验签的 C3 声明重建（只含白名单字段，客户端注入值不转发）。
  struct VerifiedJoin {
    crossdesk::ticket::Result ticket;
    std::string raw_ticket, cnf_sig;
    int64_t cnf_ts = 0;
    json bridge_row = nullptr;
  };

  // 一条 bridge rendezvous 注册的归属（用于注销/断连/超时清理与鉴权）。
  struct BridgeSessionOwner {
    std::string rendezvous, bridge_host, host_user;
  };

  bool IsAuthorizedPeerSignal(websocketpp::connection_hdl hdl,
                              const std::string& user_id,
                              const std::string& remote_user_id,
                              const std::string& transmission_id) const;
  bool AddTurnCredentials(json& message, const std::string& user_id) const;
  void AddLoginIceConfig(json& message, const json& request,
                         const std::string& user_id) const;
  void AddConnectionIceConfig(json& message, const std::string& user_id) const;
  void AuthenticateDevice(websocketpp::connection_hdl hdl,
                          const std::string& source_address,
                          const std::string& device_id,
                          const std::string& password, json failure,
                          DeviceAuthLimiter::Operation operation,
                          const CredentialDispatch& dispatch,
                          std::function<void()> on_verified,
                          const std::string& bind_login_key = "");
  bool CompleteLogin(websocketpp::connection_hdl hdl, const json& request,
                     const std::string& host_id,
                     const DeviceCredential& credential, bool registration,
                     std::optional<int64_t> reconnect_expires = std::nullopt,
                     const std::string& verified_login_key = "");
  void RegisterDevice(websocketpp::connection_hdl hdl,
                       const std::string& source, const std::string& kind,
                       json failure, const CredentialDispatch& dispatch,
                       std::function<void(const DeviceCredential&, bool)> finish,
                       const std::string& login_public_key = "");
  bool LoginWithKey(websocketpp::connection_hdl hdl, const json& request,
                    const std::string& source, const CredentialDispatch& dispatch,
                    std::function<void()> on_login);
  void RunCredentialWork(websocketpp::connection_hdl hdl,
                         const std::string& source_address, json failure,
                         CredentialWork work,
                         const CredentialDispatch& dispatch);
  // Join 收尾：票据或口令认证通过后绑定 guest、登记会话并通知 host。
  // ticket_join 只用于结构化日志里的认证来源；verified 非空时把已验证的 join
  // 上下文转发给 host：C1 路径转发 §3.4 末的二次绑定上下文，C3 路径转发
  // §5.2/§6.4 的 hop A `bridge` 行（含 C4 admission）。
  void FinishJoin(websocketpp::connection_hdl hdl,
                  const std::string& transmission_id,
                  const std::string& user_id, const std::string& request_id,
                  bool ticket_join, json failure,
                  const VerifiedJoin* verified = nullptr);

  // bridge 注册清理：registry 记录 + host 绑定 + 归属跟踪 + 投递状态。
  void ReleaseBridgeSession(const BridgeSessionOwner& owner);
  void ForgetBridgeSessions(websocketpp::connection_hdl hdl);
  void ForgetBridgeSession(const std::string& rendezvous,
                           const std::string& host_user);
  void SweepBridgeSessions();
  void TrackBridgeSession(websocketpp::connection_hdl hdl,
                          const BridgeSessionOwner& owner);

  std::shared_ptr<TransmissionManager> transmission_manager_;
  DeviceDBManager* device_db_manager_;
  std::shared_ptr<TurnCredentialIssuer> turn_credential_issuer_;
  std::shared_ptr<IceServerConfigIssuer> ice_config_issuer_;
  std::shared_ptr<DeviceAuthLimiter> device_auth_limiter_;
  CredentialWorkLimiter credential_work_limiter_;
  struct LoginChallenge {
    std::string id, public_key, nonce;
    std::chrono::steady_clock::time_point expires;
  };
  // Application-worker owned; challenges belong to connections, never to an ID.
  std::map<websocketpp::connection_hdl, LoginChallenge,
           std::owner_less<websocketpp::connection_hdl>> login_challenges_;
  std::chrono::steady_clock::time_point next_login_challenge_cleanup_{};
  CredentialWorkLimiter key_login_limiter_{DeviceAuthLimiter::Clock::now, 120};
  std::function<void(websocketpp::connection_hdl, json)> send_msg_;
  std::mutex password_change_mutex_;
  std::unordered_map<std::string, PasswordChangeResult>
      password_change_results_;
  std::deque<std::string> password_change_result_order_;
  struct Delivery {
    websocketpp::connection_hdl guest, host;
    std::string request_id, delivery_id;
    std::chrono::steady_clock::time_point started;
    enum class Status { Waiting, Checking, Received, TimedOut };
    Status status = Status::Waiting;
    bool first_frame = false;
  };
  using DeliveryKey = std::pair<std::string, std::string>;  // transmission, guest ID
  std::map<DeliveryKey, Delivery> deliveries_;  // Application worker only.
  // bridge rendezvous 注册归属：connection → 该连接注册的 rendezvous。用于
  // 注销、连接断开清理与"只有注册者可撤销"的鉴权；application worker only。
  std::map<websocketpp::connection_hdl, std::vector<BridgeSessionOwner>,
           std::owner_less<websocketpp::connection_hdl>>
      bridge_sessions_;
  uint64_t delivery_sequence_ = 0, receipts_ = 0, delivery_timeouts_ = 0, first_frames_ = 0;
  std::vector<int64_t> frame_times_ms_, receipt_times_ms_;
  std::set<websocketpp::connection_hdl, std::owner_less<websocketpp::connection_hdl>> receipt_hosts_;
  void AddLoginCapabilities(websocketpp::connection_hdl hdl, const json& request, json& reply);
  bool ConfirmDelivery(const DeliveryKey& key, websocketpp::connection_hdl host,
                       const std::string& delivery_id);
  SessionRecovery* recovery_ = nullptr;
};

#endif
