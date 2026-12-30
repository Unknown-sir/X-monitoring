from datetime import datetime
from sqlalchemy import Column, Integer, String, Float, Text, Boolean, DateTime, ForeignKey, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship
from db import Base


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    password: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="user")
    telegram_chat_id: Mapped[str] = mapped_column(String(64), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    wallet_balance: Mapped[int] = mapped_column(Integer, default=0)
    permissions: Mapped[str] = mapped_column(Text, nullable=True)
    full_name: Mapped[str] = mapped_column(String(150), nullable=True)
    phone_number: Mapped[str] = mapped_column(String(32), nullable=True)
    national_id: Mapped[str] = mapped_column(String(16), nullable=True)
    kyc_status: Mapped[str] = mapped_column(String(32), default="unverified")
    kyc_required: Mapped[bool] = mapped_column(Boolean, default=False)
    kyc_reject_reason: Mapped[str] = mapped_column(Text, nullable=True)
    kyc_submitted_at: Mapped[str] = mapped_column(String(64), nullable=True)
    gender: Mapped[str] = mapped_column(String(16), nullable=True)
    is_banned: Mapped[bool] = mapped_column(Boolean, default=False)
    ban_reason: Mapped[str] = mapped_column(Text, nullable=True)
    banned_at: Mapped[str] = mapped_column(String(64), nullable=True)
    last_low_wallet_ticket_at: Mapped[str] = mapped_column(String(64), nullable=True)


class UserServer(Base):
    __tablename__ = "user_servers"
    __table_args__ = (UniqueConstraint("user_id", "server_id", name="uq_user_server"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id", ondelete="CASCADE"))
    server_id: Mapped[int] = mapped_column(Integer, ForeignKey("servers.id", ondelete="CASCADE"))


class EsxiHost(Base):
    __tablename__ = "esxi_hosts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120))
    ip: Mapped[str] = mapped_column(String(64))
    port: Mapped[int] = mapped_column(Integer, default=22)
    username: Mapped[str] = mapped_column(String(64), default="root")
    password: Mapped[str] = mapped_column(Text)
    default_datastore: Mapped[str] = mapped_column(String(128), default="datastore1")
    default_network: Mapped[str] = mapped_column(String(128), default="VM Network")
    template_vmdk: Mapped[str] = mapped_column(String(256), nullable=True)
    total_cpu_cores: Mapped[int] = mapped_column(Integer, default=0)
    total_ram_gb: Mapped[int] = mapped_column(Integer, default=0)
    total_disk_gb: Mapped[int] = mapped_column(Integer, default=0)
    reserved_cpu_cores: Mapped[int] = mapped_column(Integer, default=0)
    reserved_ram_gb: Mapped[int] = mapped_column(Integer, default=0)
    reserved_disk_gb: Mapped[int] = mapped_column(Integer, default=0)
    sales_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    servers: Mapped[list["Server"]] = relationship(back_populates="esxi_host")


class VpsPlan(Base):
    __tablename__ = "vps_plans"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    code: Mapped[str] = mapped_column(String(64), unique=True)
    name_fa: Mapped[str] = mapped_column(String(120))
    name_en: Mapped[str] = mapped_column(String(120))
    cpus: Mapped[int] = mapped_column(Integer, default=1)
    ram_gb: Mapped[int] = mapped_column(Integer, default=2)
    disk_gb: Mapped[int] = mapped_column(Integer, default=20)
    traffic_gib: Mapped[float] = mapped_column(Float, default=1000.0)
    price_toman: Mapped[int] = mapped_column(Integer, default=1190000)
    promo_price_toman: Mapped[int] = mapped_column(Integer, nullable=True)
    promo_label: Mapped[str] = mapped_column(String(120), nullable=True)
    promo_active: Mapped[bool] = mapped_column(Boolean, default=False)
    badge: Mapped[str] = mapped_column(String(64), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)


class IpPool(Base):
    __tablename__ = "ip_pool"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ip_address: Mapped[str] = mapped_column(String(64), unique=True)
    netmask: Mapped[str] = mapped_column(String(32), default="24")
    gateway: Mapped[str] = mapped_column(String(64))
    ipv6: Mapped[str] = mapped_column(String(128), nullable=True)
    ipv6_gateway: Mapped[str] = mapped_column(String(128), nullable=True)
    mac_address: Mapped[str] = mapped_column(String(32), nullable=True)
    is_allocated: Mapped[bool] = mapped_column(Boolean, default=False)
    ip_status: Mapped[str] = mapped_column(String(32), default="free")
    quarantine_reason: Mapped[str] = mapped_column(String(255), nullable=True)
    server_id: Mapped[int] = mapped_column(Integer, ForeignKey("servers.id", ondelete="SET NULL"), nullable=True)
    notes: Mapped[str] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class Server(Base):
    __tablename__ = "servers"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120))
    ip: Mapped[str] = mapped_column(String(64))
    username: Mapped[str] = mapped_column(String(64))
    password: Mapped[str] = mapped_column(Text)
    traffic_limit: Mapped[float] = mapped_column(Float, default=0.0)
    telegram_chat_id: Mapped[str] = mapped_column(String(64), nullable=True)
    traffic_usage: Mapped[float] = mapped_column(Float, default=0.0)
    reset_date: Mapped[str] = mapped_column(String(10), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    active: Mapped[bool] = mapped_column(Boolean, default=True)

    # ESXi and Network Specific Fields
    esxi_host_id: Mapped[int] = mapped_column(Integer, ForeignKey("esxi_hosts.id", ondelete="SET NULL"), nullable=True)
    vmid: Mapped[int] = mapped_column(Integer, nullable=True)
    vm_name: Mapped[str] = mapped_column(String(120), nullable=True)
    is_suspended: Mapped[bool] = mapped_column(Boolean, default=False)
    suspend_reason: Mapped[str] = mapped_column(String(32), nullable=True)
    netmask: Mapped[str] = mapped_column(String(32), default="24")
    gateway: Mapped[str] = mapped_column(String(64), nullable=True)
    ipv6: Mapped[str] = mapped_column(String(128), nullable=True)
    ipv6_gateway: Mapped[str] = mapped_column(String(128), nullable=True)
    extra_ips: Mapped[str] = mapped_column(Text, nullable=True)
    mac_address: Mapped[str] = mapped_column(String(32), nullable=True)
    plan_name: Mapped[str] = mapped_column(String(64), nullable=True)
    cpus: Mapped[int] = mapped_column(Integer, default=2)
    ram_mb: Mapped[int] = mapped_column(Integer, default=2048)
    disk_gb: Mapped[int] = mapped_column(Integer, default=20)
    provisioning_status: Mapped[str] = mapped_column(String(32), default="ready")
    power_state: Mapped[str] = mapped_column(String(16), default="on")
    post_expiry_notified: Mapped[bool] = mapped_column(Boolean, default=False)
    billing_type: Mapped[str] = mapped_column(String(32), default="monthly")
    hourly_rate_toman: Mapped[int] = mapped_column(Integer, default=0)
    last_billed_at: Mapped[str] = mapped_column(String(64), nullable=True)
    last_billed_traffic_gib: Mapped[float] = mapped_column(Float, default=0.0)
    test_expires_at: Mapped[str] = mapped_column(String(64), nullable=True)
    min_delete_until: Mapped[str] = mapped_column(String(64), nullable=True)
    expires_at: Mapped[str] = mapped_column(String(64), nullable=True)
    expiry_warned_at: Mapped[str] = mapped_column(String(64), nullable=True)
    monthly_price: Mapped[int] = mapped_column(Integer, default=0)
    os_name: Mapped[str] = mapped_column(String(120), default="Ubuntu 22.04 LTS")
    template_vmdk: Mapped[str] = mapped_column(String(500), nullable=True)
    last_esxi_rx_bytes: Mapped[int] = mapped_column(Integer, default=0)
    last_esxi_tx_bytes: Mapped[int] = mapped_column(Integer, default=0)
    low_traffic_ticket_sent_at: Mapped[str] = mapped_column(String(64), nullable=True)
    rdns_ptr: Mapped[str] = mapped_column(String(255), nullable=True)
    app_slug: Mapped[str] = mapped_column(String(64), nullable=True)

    esxi_host: Mapped["EsxiHost"] = relationship(back_populates="servers")
    samples: Mapped[list["TrafficSample"]] = relationship(back_populates="server", cascade="all,delete-orphan")
    events: Mapped[list["Event"]] = relationship(back_populates="server", cascade="all,delete-orphan")


class TrafficSample(Base):
    __tablename__ = "traffic_samples"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    server_id: Mapped[int] = mapped_column(Integer, ForeignKey("servers.id", ondelete="CASCADE"))
    usage_gib: Mapped[float] = mapped_column(Float)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    server: Mapped["Server"] = relationship(back_populates="samples")


class Event(Base):
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    server_id: Mapped[int] = mapped_column(Integer, ForeignKey("servers.id", ondelete="CASCADE"))
    level: Mapped[str] = mapped_column(String(16))
    message: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    notified: Mapped[bool] = mapped_column(Boolean, default=False)
    server: Mapped["Server"] = relationship(back_populates="events")


class SystemSetting(Base):
    __tablename__ = "system_settings"

    key = Column(String(100), primary_key=True)
    value = Column(Text, nullable=True)
    updated_at = Column(String(64), nullable=True)
    stale_24h_notified_at = Column(String(64), nullable=True)


class PaymentRequest(Base):
    __tablename__ = "payment_requests"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, nullable=False, index=True)
    username = Column(String(150), nullable=False)
    request_type = Column(String(50), nullable=False)
    title = Column(String(255), nullable=False)
    amount_toman = Column(Integer, nullable=False, default=0)
    receipt_filename = Column(String(255), nullable=False)
    tracking_note = Column(String(255), nullable=True)
    payload_json = Column(Text, nullable=True)
    status = Column(String(32), nullable=False, default="pending")
    reject_reason = Column(Text, nullable=True)
    decided_by = Column(String(100), nullable=True)
    decided_at = Column(String(64), nullable=True)
    telegram_msg_id = Column(Integer, nullable=True)
    fulfillment_note = Column(Text, nullable=True)
    created_at = Column(String(64), nullable=False)


class WebTicket(Base):
    __tablename__ = "web_tickets"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, nullable=False, index=True)
    username = Column(String(150), nullable=False)
    subject = Column(String(255), nullable=False)
    message = Column(Text, nullable=False)
    admin_reply = Column(Text, nullable=True)
    status = Column(String(32), nullable=False, default="open")
    department = Column(String(50), nullable=False, default="technical")
    priority = Column(String(32), nullable=False, default="medium")
    server_id = Column(Integer, nullable=True)
    internal_note = Column(Text, nullable=True)
    created_at = Column(String(64), nullable=False)
    updated_at = Column(String(64), nullable=True)


class TicketMessage(Base):
    __tablename__ = "ticket_messages"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ticket_id = Column(Integer, nullable=False, index=True)
    sender_role = Column(String(32), nullable=False, default="user")
    sender_name = Column(String(150), nullable=False)
    sender_badge = Column(String(100), nullable=True)
    message = Column(Text, nullable=False)
    attachment_filename = Column(String(255), nullable=True)
    created_at = Column(String(64), nullable=False)


class OsTemplate(Base):
    __tablename__ = "os_templates"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(150), nullable=False)
    code = Column(String(64), unique=True, nullable=False)
    vmdk_path = Column(String(500), nullable=False)
    os_family = Column(String(50), nullable=False, default="ubuntu")
    active = Column(Boolean, nullable=False, default=True)


class Coupon(Base):
    __tablename__ = "coupons"

    id = Column(Integer, primary_key=True, autoincrement=True)
    code = Column(String(64), unique=True, nullable=False)
    discount_type = Column(String(32), nullable=False, default="percent")
    discount_value = Column(Integer, nullable=False, default=10)
    scope = Column(String(32), nullable=False, default="server")
    max_uses = Column(Integer, nullable=False, default=10)
    used_count = Column(Integer, nullable=False, default=0)
    active = Column(Boolean, nullable=False, default=True)
    created_at = Column(String(64), nullable=True)


class License(Base):
    __tablename__ = "licenses"

    id = Column(Integer, primary_key=True, autoincrement=True)
    license_key = Column(String(120), unique=True, nullable=False)
    expiry_date = Column(String(32), nullable=False)
    trial_active = Column(Boolean, nullable=False, default=False)


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, nullable=False, index=True)
    code_hash = Column(String(128), nullable=False)
    expires_at = Column(Float, nullable=False)
    attempts = Column(Integer, nullable=False, default=0)
    used = Column(Boolean, nullable=False, default=False)
    created_at = Column(String(64), nullable=True)


class PasswordResetRequest(Base):
    __tablename__ = "password_reset_requests"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, nullable=False, index=True)
    username = Column(String(120), nullable=False)
    new_password_hash = Column(Text, nullable=False)
    contact_info = Column(String(255), nullable=True)
    request_ip = Column(String(64), nullable=True)
    tracking_code = Column(String(64), unique=True, nullable=True)
    status = Column(String(32), nullable=False, default="pending")
    decided_by = Column(String(120), nullable=True)
    decided_at = Column(String(64), nullable=True)
    created_at = Column(String(64), nullable=True)


class LiveChatSession(Base):
    __tablename__ = "live_chat_sessions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_token = Column(String(128), unique=True, nullable=False)
    user_id = Column(Integer, nullable=True)
    visitor_name = Column(String(120), nullable=False)
    visitor_contact = Column(String(120), nullable=True)
    visitor_ip = Column(String(64), nullable=True)
    created_at = Column(String(64), nullable=False)
    updated_at = Column(String(64), nullable=False)


class LiveChatMessage(Base):
    __tablename__ = "live_chat_messages"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(Integer, nullable=False, index=True)
    sender = Column(String(32), nullable=False, default="user")
    sender_name = Column(String(120), nullable=True)
    message_text = Column(Text, nullable=False)
    tg_message_id = Column(Integer, nullable=True)
    created_at = Column(String(64), nullable=False)


class BannedIp(Base):
    __tablename__ = "banned_ips"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ip = Column(String(64), unique=True, nullable=False)
    reason = Column(Text, nullable=True)
    banned_by = Column(String(120), nullable=True)
    created_at = Column(String(64), nullable=False)


class WalletTransaction(Base):
    __tablename__ = "wallet_transactions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, nullable=False, index=True)
    amount = Column(Integer, nullable=False)
    balance_after = Column(Integer, nullable=False, default=0)
    tx_type = Column(String(64), nullable=False)
    server_id = Column(Integer, nullable=True)
    description = Column(Text, nullable=True)
    created_at = Column(String(64), nullable=False)


class UserSshKey(Base):
    __tablename__ = "user_ssh_keys"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, nullable=False, index=True)
    label = Column(String(120), nullable=False)
    public_key = Column(Text, nullable=False)
    fingerprint = Column(String(128), nullable=True)
    created_at = Column(String(64), nullable=False)
