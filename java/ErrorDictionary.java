import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Embedded SMSC, SMPP and GSM MAP error dictionaries from ddunaev247/CDR_IDE.
 * Compatible with Java 8+.
 */
public final class ErrorDictionary {

    public static final class ErrInfo {
        public final int codeNum;
        public final String symbol;
        public final String name;
        public final String desc;
        public final boolean ok;

        public ErrInfo(int codeNum, String symbol, String name, String desc, boolean ok) {
            this.codeNum = codeNum;
            this.symbol = symbol;
            this.name = name;
            this.desc = desc;
            this.ok = ok;
        }
    }

    public static final Map<Integer, ErrInfo> SMPP_ERRORS;
    public static final Map<Integer, ErrInfo> GSM_MAP_ERRORS;
    public static final Map<Integer, String> SMPP_MSG_STATES;

    static {
        Map<Integer, ErrInfo> smpp = new LinkedHashMap<Integer, ErrInfo>();
        smpp.put(0, new ErrInfo(0, "ESME_ROK", "Успешно", "Запрос успешно принят и обработан.", true));
        smpp.put(1, new ErrInfo(1, "ESME_RINVMSGLEN", "Недопустимая длина сообщения", "Превышена или неверно указана длина short_message/payload.", false));
        smpp.put(2, new ErrInfo(2, "ESME_RINVCMDLEN", "Недопустимая длина команды", "Длина команды в заголовке PDU не соответствует формату.", false));
        smpp.put(3, new ErrInfo(3, "ESME_RINVCMDID", "Недопустимый ID команды", "Команда не поддерживается или не распознана SMSC.", false));
        smpp.put(4, new ErrInfo(4, "ESME_RINVBNDSTS", "Неверный статус сессии (BIND)", "Команда вызвана в неподходящем состоянии сессии.", false));
        smpp.put(5, new ErrInfo(5, "ESME_RALYBND", "Уже авторизован", "Повторная попытка BIND при активной сессии.", false));
        smpp.put(6, new ErrInfo(6, "ESME_RINVPRTFLG", "Неверный приоритет", "Значение приоритета вне допустимого диапазона (0-3).", false));
        smpp.put(7, new ErrInfo(7, "ESME_RINVREGDLVFLG", "Неверный флаг DLR", "Недопустимое значение registered_delivery.", false));
        smpp.put(8, new ErrInfo(8, "ESME_RSYSERR", "Системная ошибка", "Внутренний сбой на стороне SMSC / шлюза.", false));
        smpp.put(10, new ErrInfo(10, "ESME_RINVSRCADR", "Неверный адрес отправителя", "Формат или значение source_addr не соответствует правилам маршрутизации.", false));
        smpp.put(11, new ErrInfo(11, "ESME_RINVDSTADR", "Неверный адрес получателя", "Номер destination_addr некорректен или отсутствует в плане нумерации.", false));
        smpp.put(12, new ErrInfo(12, "ESME_RINVMSGID", "Недопустимый ID сообщения", "Указанный message_id не найден на SMSC.", false));
        smpp.put(13, new ErrInfo(13, "ESME_RBINDFAIL", "Ошибка авторизации (Bind Failed)", "Отказ в установлении сессии BIND со стороны SMSC.", false));
        smpp.put(14, new ErrInfo(14, "ESME_RINVPASWD", "Неверный пароль", "Неверный пароль учетной записи при BIND.", false));
        smpp.put(15, new ErrInfo(15, "ESME_RINVSYSID", "Неверный System ID", "Учетная запись system_id не зарегистрирована.", false));
        smpp.put(17, new ErrInfo(17, "ESME_RCANCELFAIL", "Сбой отмены", "Не удалось отменить сообщение.", false));
        smpp.put(19, new ErrInfo(19, "ESME_RREPLACEFAIL", "Сбой замены", "Не удалось заменить сообщение.", false));
        smpp.put(20, new ErrInfo(20, "ESME_RMSGQFUL", "Очередь переполнена", "Буфер сообщений SMSC переполнен.", false));
        smpp.put(21, new ErrInfo(21, "ESME_RINVSERTYP", "Неверный service_type", "Указанный service_type не поддерживается.", false));
        smpp.put(51, new ErrInfo(51, "ESME_RINVNUMDESTS", "Недопустимое число адресатов", "Число получателей в submit_multi превышает лимит.", false));
        smpp.put(67, new ErrInfo(67, "ESME_RINVESMCLASS", "Недопустимый esm_class", "Неверные битовые флаги типа сообщения.", false));
        smpp.put(69, new ErrInfo(69, "ESME_RSUBMITFAIL", "Сбой отправки (submit_sm)", "Общий сбой обработки сообщения при отправке.", false));
        smpp.put(72, new ErrInfo(72, "ESME_RINVSRCTON", "Неверный TON отправителя", "Недопустимый Type of Number для source_addr.", false));
        smpp.put(73, new ErrInfo(73, "ESME_RINVSRCNPI", "Неверный NPI отправителя", "Недопустимый NPI для source_addr.", false));
        smpp.put(80, new ErrInfo(80, "ESME_RINVDSTTON", "Неверный TON получателя", "Недопустимый Type of Number для destination_addr.", false));
        smpp.put(81, new ErrInfo(81, "ESME_RINVDSTNPI", "Неверный NPI получателя", "Недопустимый NPI для destination_addr.", false));
        smpp.put(88, new ErrInfo(88, "ESME_RTHROTTLED", "Превышен лимит / Троттлинг", "Превышена разрешенная скорость отправки (TPS).", false));
        smpp.put(97, new ErrInfo(97, "ESME_RINVSCHED", "Неверное время отложенной доставки", "Некорректный формат времени schedule_delivery_time.", false));
        smpp.put(98, new ErrInfo(98, "ESME_RINVEXPIRY", "Неверный срок жизни", "Некорректный формат периода валидности validity_period.", false));
        smpp.put(99, new ErrInfo(99, "ESME_RINVDFTMSGID", "Шаблон не найден", "Номер предустановленного шаблона sm_default_msg_id не найден.", false));
        smpp.put(100, new ErrInfo(100, "ESME_RX_T_APPN", "Временная ошибка ESME", "ESME Receiver временно не может принять сообщение.", false));
        smpp.put(101, new ErrInfo(101, "ESME_RX_P_APPN", "Постоянная ошибка ESME", "ESME Receiver окончательно отклонил сообщение.", false));
        smpp.put(102, new ErrInfo(102, "ESME_RX_R_APPN", "Отказ приема ESME", "Сообщение отклонено приемником ESME.", false));
        smpp.put(103, new ErrInfo(103, "ESME_RQUERYFAIL", "Сбой запроса статуса", "Не удалось получить информацию о статусе сообщения.", false));
        smpp.put(192, new ErrInfo(192, "ESME_RINVOPTPARSTREAM", "Ошибка TLV параметров", "Нарушен формат TLV в блоке optional параметров.", false));
        smpp.put(193, new ErrInfo(193, "ESME_ROPTPARNOTALLWD", "TLV параметр не разрешен", "TLV параметр недопустим для данного типа PDU.", false));
        smpp.put(194, new ErrInfo(194, "ESME_RINVPARLEN", "Неверная длина TLV", "Длина TLV параметра не соответствует спецификации.", false));
        smpp.put(195, new ErrInfo(195, "ESME_RMISSINGOPTPARAM", "Отсутствует обязательный TLV", "Ожидаемый TLV параметр не был передан.", false));
        smpp.put(196, new ErrInfo(196, "ESME_RINVOPTPARAMVAL", "Недопустимое значение TLV", "Значение поля внутри TLV некорректно.", false));
        smpp.put(254, new ErrInfo(254, "ESME_RDELIVERYFAILURE", "Сбой доставки", "Ошибка доставки сообщения конечному абоненту.", false));
        smpp.put(255, new ErrInfo(255, "ESME_RUNKNOWNERR", "Неизвестная ошибка", "Неклассифицированная ошибка SMPP.", false));
        smpp.put(422, new ErrInfo(422, "LICENSE_RATE_LIMIT", "Лимит по лицензии", "Превышена лицензионная скорость (TPS).", false));
        smpp.put(1057, new ErrInfo(1057, "ESME_RTIMEOUT", "Timeout", "Истекло время ожидания ответа.", false));
        smpp.put(1058, new ErrInfo(1058, "ESME_RLICENSE", "License Error", "Превышен лимит SMS/сек или лицензионное ограничение.", false));
        smpp.put(1059, new ErrInfo(1059, "ESME_RCHARGING", "Charging Error", "Недостаточно средств или ошибка тарификации.", false));
        smpp.put(1107, new ErrInfo(1107, "ESME_RDESTAPPSCREENING", "Dest Screening", "Отклонено скринингом приложения получателя.", false));
        smpp.put(1108, new ErrInfo(1108, "ESME_RSRCAPPSCREENING", "Source Screening", "Отклонено скринингом приложения отправителя.", false));
        smpp.put(1109, new ErrInfo(1109, "ESME_RROUTING", "No Routing Found", "Не найден маршрут для адреса получателя.", false));
        smpp.put(1110, new ErrInfo(1110, "ESME_RNOACTIVESESSION", "No Active Session", "У принимающей стороны нет активной SMPP-сессии.", false));
        smpp.put(1114, new ErrInfo(1114, "ESME_RDESTGLBSCREENING", "Dest Global Screening", "Отклонено глобальным скринингом получателя.", false));
        smpp.put(1115, new ErrInfo(1115, "ESME_RSRCGLBSCREENING", "Source Global Screening", "Отклонено глобальным скринингом отправителя.", false));
        smpp.put(1120, new ErrInfo(1120, "ESME_RSUBSCRIBERNOTACTIVE", "Subscriber Not Active", "Абонент не активен.", false));
        smpp.put(1126, new ErrInfo(1126, "ESME_RNOCONCATSMSPRIVILEGE", "No Concat Privilege", "Нет прав на отправку составных SMS.", false));
        SMPP_ERRORS = Collections.unmodifiableMap(smpp);

        Map<Integer, ErrInfo> map = new LinkedHashMap<Integer, ErrInfo>();
        map.put(0, new ErrInfo(0, "OK", "Успешно", "Успешно / Без ошибок", true));
        map.put(1, new ErrInfo(1, "UnknownSubscriber", "UnknownSubscriber", "Неизвестный абонент (отсутствует в HLR/VLR)", false));
        map.put(2, new ErrInfo(2, "UnknownMSC", "UnknownMSC", "Неизвестный MSC / Превышен лимит лицензии", false));
        map.put(3, new ErrInfo(3, "ChargingFailure", "ChargingFailure", "Ошибка тарификации", false));
        map.put(5, new ErrInfo(5, "UnidentifiedSubscriber", "UnidentifiedSubscriber", "Неидентифицированный абонент", false));
        map.put(6, new ErrInfo(6, "AbsentSubscriberSM", "AbsentSubscriberSM", "Абонент недоступен для приема SMS (выключен или вне зоны)", false));
        map.put(9, new ErrInfo(9, "IllegalSubscriber", "IllegalSubscriber", "Нелегитимный абонент", false));
        map.put(10, new ErrInfo(10, "BearerServiceNotProvisioned", "BearerServiceNotProvisioned", "Услуга передачи данных не подключена", false));
        map.put(11, new ErrInfo(11, "TeleserviceNotProvisioned", "TeleserviceNotProvisioned", "Услуга SMS не подключена абоненту", false));
        map.put(12, new ErrInfo(12, "IllegalEquipment", "IllegalEquipment", "Недопустимое оборудование / IMEI", false));
        map.put(13, new ErrInfo(13, "CallBarred", "CallBarred", "Доставка запрещена / Вызовы заблокированы", false));
        map.put(14, new ErrInfo(14, "OperatorDeterminedBarring", "OperatorDeterminedBarring", "Запрет доставки оператором", false));
        map.put(19, new ErrInfo(19, "MessageWaitingListFull", "MessageWaitingListFull", "Очередь ожидания SMS в HLR переполнена", false));
        map.put(20, new ErrInfo(20, "MemoryCapacityExceeded", "MemoryCapacityExceeded", "Память SIM/телефона переполнена", false));
        map.put(21, new ErrInfo(21, "FacilityNotSupported", "FacilityNotSupported", "Услуга не поддерживается", false));
        map.put(27, new ErrInfo(27, "AbsentSubscriber", "AbsentSubscriber", "Абонент временно отсутствует", false));
        map.put(28, new ErrInfo(28, "AbsentSubscriberUnreachable", "AbsentSubscriberUnreachable", "Абонент недоступен в сети", false));
        map.put(31, new ErrInfo(31, "SubscriberBusyForMTSMS", "SubscriberBusyForMTSMS", "Абонент занят другим сеансом MT-SMS", false));
        map.put(32, new ErrInfo(32, "SMDeliveryFailure", "SMDeliveryFailure", "Сбой доставки SMS / Переполнена память ТА", false));
        map.put(33, new ErrInfo(33, "SystemFailureMemory", "SystemFailureMemory", "Системный сбой / Переполнение памяти", false));
        map.put(34, new ErrInfo(34, "SystemFailure", "SystemFailure", "Сбой сигнальной подсистемы", false));
        map.put(35, new ErrInfo(35, "DataMissing", "DataMissing", "Отсутствует обязательный параметр MAP", false));
        map.put(36, new ErrInfo(36, "UnexpectedDataValue", "UnexpectedDataValue", "Некорректное значение параметра", false));
        map.put(51, new ErrInfo(51, "InvalidSMEAddress", "InvalidSMEAddress", "Неверный адрес SME", false));
        map.put(52, new ErrInfo(52, "IncompatibleTerminal", "IncompatibleTerminal", "Несовместимый терминал", false));
        map.put(71, new ErrInfo(71, "UnknownAlphabet", "UnknownAlphabet", "Неизвестный алфавит / кодировка", false));
        map.put(4101, new ErrInfo(4101, "ERROR_REMOTE_NODE_NOT_REACHABLE", "Node Not Reachable", "Удаленный узел недоступен (MTP/SCCP failure)", false));
        map.put(4103, new ErrInfo(4103, "ERROR_RESOURCE_LIMITATION_CONGESTION", "Congestion", "Перегрузка / Ограничение ресурсов сети", false));
        map.put(4104, new ErrInfo(4104, "ERROR_RESOURCE_UNAVAILABLE", "Resource Unavailable", "Ресурс недоступен — большая очередь SMS у абонента", false));
        map.put(4107, new ErrInfo(4107, "ERROR_PROVIDER_MALFUNCTION", "Provider Malfunction", "Сбой провайдера TCAP / Направление недоступно (P-Abort)", false));
        map.put(4108, new ErrInfo(4108, "ERROR_DIALOGUE_RELEASED", "Dialogue Released", "Диалог или транзакция сброшены (Unrecognized TID)", false));
        map.put(4109, new ErrInfo(4109, "ERROR_P_ABORT_RESOURCE_LIMITATION", "P-Abort Timeout", "Ограничение ресурсов / Таймаут транзакции IPSTG", false));
        map.put(4124, new ErrInfo(4124, "ERROR_NO_RESPONSE_FROM_THE_PEER", "Peer Timeout", "Таймаут ожидания ответа от сети GSM", false));
        map.put(4352, new ErrInfo(4352, "ERROR_MAX_MESSAGE_LIMIT_REACHED", "Max Limit / Timeout", "Таймаут ожидания SRI/MT SMS или превышен лимит (Throttler)", false));
        map.put(4363, new ErrInfo(4363, "ERROR_NO_ROUTING_FOUND", "No Routing Found", "Не найден маршрут / Неверный номер получателя", false));
        map.put(4364, new ErrInfo(4364, "ERROR_ADDRESS_BARRED", "Address Barred", "Orig MSC или адрес отправителя заблокирован скринингом", false));
        map.put(4367, new ErrInfo(4367, "ERROR_NOTICE_NO_TRANSLATION", "SCCP No Translation", "Нет трансляции GT для конкретного адреса (сбой SCCP)", false));
        map.put(4369, new ErrInfo(4369, "ERROR_NOTICE_UNEQUIPPED_USER", "SCCP Unequipped", "Подсистема SCCP не подключена (Unequipped User)", false));
        map.put(8217, new ErrInfo(8217, "ERROR_QUEUE_FULL", "SFE Queue Full", "Очередь MSISDN в SFE переполнена", false));
        map.put(8219, new ErrInfo(8219, "ERROR_SM_IS_EXPIRED", "SMS Expired", "Истёк срок жизни (валидности) SMS", false));
        map.put(8234, new ErrInfo(8234, "ERROR_THROTTLER_FAILURE", "Throttler Failure", "Транзакция отклонена проверкой Throttler / License", false));
        map.put(12294, new ErrInfo(12294, "UNBOUND_CLIENT_IMPL", "Unbound Client", "Приложение получателя не подключено к SMSC (Unbound)", false));
        map.put(12298, new ErrInfo(12298, "TCP_SENT_FAILURE", "TCP Sent Failure", "Ошибка TCP при отправке клиенту", false));
        map.put(12301, new ErrInfo(12301, "ROUTE_NOT_FOUND", "Route Not Found", "Маршрут SMPP не найден", false));
        map.put(12302, new ErrInfo(12302, "DEST_ADDRESS_GLOBAL_BLOCKED", "Dest Blocked", "Адрес получателя заблокирован глобальным скринингом", false));
        map.put(12304, new ErrInfo(12304, "ORIG_ADDRESS_GLOBAL_BLOCKED", "Orig Blocked", "Адрес отправителя заблокирован глобальным скринингом", false));
        GSM_MAP_ERRORS = Collections.unmodifiableMap(map);

        Map<Integer, String> states = new LinkedHashMap<Integer, String>();
        states.put(0, "SCHEDULED");
        states.put(1, "ENROUTE");
        states.put(2, "DELIVERED");
        states.put(3, "EXPIRED");
        states.put(4, "DELETED");
        states.put(5, "UNDELIVERABLE");
        states.put(6, "ACCEPTED");
        states.put(7, "UNKNOWN");
        states.put(8, "REJECTED/DELIVERED");
        SMPP_MSG_STATES = Collections.unmodifiableMap(states);
    }

    private ErrorDictionary() {}

    public static ErrInfo lookupSmpp(int code) {
        ErrInfo info = SMPP_ERRORS.get(code);
        if (info != null) return info;
        return new ErrInfo(code, String.format("0x%08x", code), "Неизвестный код SMPP", "Код отсутствует в базовой таблице.", code == 0);
    }

    public static ErrInfo lookupMap(int code) {
        ErrInfo info = GSM_MAP_ERRORS.get(code);
        if (info != null) return info;
        return new ErrInfo(code, "MAP_ERR_" + code, "MAP Error " + code, "Ошибка GSM MAP #" + code, code == 0);
    }
}
