from __future__ import annotations

from .schemas import TemplateItem


class TemplateStore:
    def __init__(self) -> None:
        self._templates: list[TemplateItem] = [
            TemplateItem(
                id="base_in_vehicle",
                name="基础车内网络",
                description="WiFi-IVI-信息CAN-网关-车身CAN-BCM 典型链路",
                mermaid="""graph LR
    wifi[WiFi Channel]
    ivi[IVI ECU]
    infoCAN[(Info CAN Bus)]
    GTW[Gateway ECU]
    bdCAN[(Body CAN Bus)]
    bcm[BCM ECU]

    wifi --- ivi
    ivi --- infoCAN
    infoCAN --- GTW
    GTW --- bdCAN
    bdCAN --- bcm""",
            ),
            TemplateItem(
                id="adas_zonal",
                name="ADAS + 分区架构",
                description="含摄像头/雷达/域控制器/分区控制器的车载拓扑",
                mermaid="""graph LR
    CAM_F[Front Camera] --> ADAS_DC[ADAS Domain Controller]
    RADAR_F[Front Radar] --> ADAS_DC
    LIDAR[Lidar] --> ADAS_DC

    ADAS_DC --> ETH[(Automotive Ethernet)]
    IVI[IVI Head Unit] --> ETH
    TBOX[T-Box] --> ETH

    ETH --> ZONE_A[Zone Controller A]
    ETH --> ZONE_B[Zone Controller B]

    ZONE_A --> CAN_A[(CAN Bus A)]
    ZONE_B --> CAN_B[(CAN Bus B)]

    CAN_A --> ECU_A1[Chassis ECU]
    CAN_A --> ECU_A2[Brake ECU]
    CAN_B --> ECU_B1[Body ECU]
    CAN_B --> ECU_B2[HVAC ECU]

    TBOX --> CLOUD[(OEM Cloud)]""",
            ),
            TemplateItem(
                id="v2x_connected",
                name="V2X 车路云协同",
                description="车端网络 + RSU + 云平台 + 手机外设",
                mermaid="""graph TD
    subgraph Vehicle["Connected Vehicle"]
        IVI[IVI]
        TBOX[T-Box / V2X OBU]
        GW[Gateway]
        CAN[(CAN Bus)]
        ETH[(Automotive Ethernet)]
        ECU[Vehicle ECU]
    end

    ECU --- CAN
    CAN --- GW
    GW --- ETH
    IVI --- ETH
    TBOX --- ETH

    TBOX --> RSU[Road Side Unit]
    RSU --> CLOUD[(Traffic Cloud Platform)]
    PHONE[Mobile App] --> CLOUD
    PHONE --> IVI""",
            ),
        ]

    def list_templates(self) -> list[TemplateItem]:
        return self._templates

    def get_template(self, template_id: str) -> TemplateItem | None:
        for item in self._templates:
            if item.id == template_id:
                return item
        return None
