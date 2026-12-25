from fastapi import FastAPI, HTTPException, Query, Depends, UploadFile
from sqlalchemy.orm import Session
from sqlalchemy import select, or_, func
from database import get_db
from models import Log, LogCreate, Base, RuleCreate, Rule, Alert, AlertLog, PatchRequest
from database import engine
from zoneinfo import ZoneInfo
import ipaddress
from datetime import datetime, timezone, timedelta
import traceback 
import time
from database import SessionLocal

allowed_patch = {'.json'}

app = FastAPI()

logs = [
    {
        "id": 1,
        "ip": "192.168.1.5",
        "username": "john",
        "action": "failed_login",
    },
    {
        "id": 2,
        "ip": "10.0.0.8",
        "username": "admin",
        "action": "login",
    },
]

SORTABLE_COLUMNS = {
            "id": Log.id,
            "timestamp": Log.timestamp,
            "username": Log.username,
            "action": Log.action,
            "ip": Log.ip,
            "severity": Log.severity,
        }

valid_severity = ["WARNING","INFO","ERROR","CRITICAL"]

def run_rule(rule:Rule, db:Session):
    window_end = datetime.now(timezone.utc)
    window_start = window_end - timedelta(minutes=rule.window)
    stmt = (
        select(Log)
        .where(Log.action == rule.action)
        .where(Log.timestamp >= window_start)
        .where(Log.timestamp <= window_end)
    )
    candidate_logs = db.scalars(stmt).all()
    logs_by_user = {}

    #grouping logs by user
    for log in candidate_logs: 
        if log.username not in logs_by_user:
            logs_by_user[log.username] = []
        logs_by_user[log.username].append(log)

    for username,logs in logs_by_user.items():
        if len(logs) >= rule.threshold:
            stmt = (select(Alert)
                    .where(Alert.username == username)
                    .where(Alert.rule_id == rule.id)
                    .where(Alert.time >= window_start)
                    .order_by(Alert.time.desc()).limit(1)
                    )
            existing_alert = db.scalars(stmt).first()
            if existing_alert: #If a log will trigger an alert, but it within the window of the previously written alert, add it to the same alert
                stmt = select(AlertLog.log_id).where(AlertLog.alert_id == existing_alert.id)  
                existing_log_ids = set(db.scalars(stmt).all())
                for log in logs: 
                    if log.id not in existing_log_ids:
                        alertlog = AlertLog(
                            alert_id = existing_alert.id,
                            log_id = log.id
                        )
                        db.add(alertlog)
                        existing_log_ids.add(log.id)
                        existing_alert.event_count += 1                 
            else: #log is not in the previous alert window, therefore is a part of a new alert
                alert = Alert(
                    username = username,
                    time=window_end,
                    event_count=len(logs),
                    rule_id = rule.id
                )
                db.add(alert)
                db.flush() 
                for log in logs:
                    alertlog = AlertLog(
                        alert_id = alert.id,
                        log_id = log.id
                    )
                    db.add(alertlog)
    db.commit()


def parse_log_line(line: str):
    parts = line.split()
    if len(parts) != 6:
        return None
    try:
        ipaddress.ip_address(parts[2])
        timestamp = parts[0] + " " + parts[1]
        parsed_timestamp = datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S")
        parsed_timestamp = parsed_timestamp.replace(tzinfo=ZoneInfo("America/New_York"))
        parts[5] = parts[5].upper()
        if parts[5] in valid_severity:
            pass
        else:
            return None
        return {
                "timestamp": parsed_timestamp,
                "ip":parts[2],
                "username":parts[3],
                "action":parts[4],
                "severity":parts[5]
            }
    except ValueError:
        return None

@app.get("/")
def root():
    return {"message": "SIEM API running"}

@app.get("/alerts")
def get_alerts(status:str | None = None, limit: int = Query(default=50, ge=1, le=100),
offset: int = Query(default=0, ge=0), db:Session = Depends(get_db)):
    stmt = select(Alert)
    if status is not None:
        if status != "open" and status != "resolved":
            raise HTTPException(
                status_code=422,
                detail="Invalid Status"
            )
        stmt = stmt.where(Alert.status==status)
    stmt = stmt.offset(offset)
    stmt = stmt.limit(limit)
    stmt = stmt.order_by(Alert.id.desc())
    return db.scalars(stmt).all()

@app.get("/alerts/{alert_id}/logs")
def get_alert_logs(alert_id: int, db:Session = Depends(get_db)):
    stmt = select(Alert).where(Alert.id == alert_id)
    alert = db.scalars(stmt).first()
    if alert is None:
        raise HTTPException(
            status_code=404,
            detail="Alert Doesn't Exist"
        )
        
    stmt = (
        select(Log)
        .join(AlertLog, Log.id == AlertLog.log_id)
        .where(AlertLog.alert_id == alert_id)
        .order_by(Log.timestamp.desc())
    )
    logs = db.scalars(stmt).all()
    
    return(logs)

@app.get("/alerts/{alert_id}")
def individual_alert(alert_id: int, db:Session = Depends(get_db)):
    stmt = select(Alert).where(Alert.id == alert_id)
    alert = db.scalars(stmt).first()
    if alert is None:
        raise HTTPException(
            status_code=404,
            detail="Alert Doesn't Exist"
        )
    return alert

@app.patch("/alerts/{alert_id}/status")
def patch_alerts( alert_id: int, body: PatchRequest, db: Session = Depends(get_db)):
    if body.status != "open" and body.status != "resolved":
        raise HTTPException(
                status_code=422,
                detail="Invalid status"
            )
    stmt = select(Alert).where(Alert.id == alert_id)
    alert = db.scalars(stmt).first()
    if alert is None:
        raise HTTPException(
            status_code=404,
            detail="Alert Doesn't exist"
        )
    alert.status = body.status
    db.commit()
    db.refresh(alert)
    return alert
    

@app.get("/logs")
def get_logs(db: Session = Depends(get_db), 
            action: list[str] | None = Query(default=None),
            username : list[str] | None = Query(default=None),
            ip: list[str] | None = Query(default=None),
            severity: list[str] | None = Query(default=None),
            search: str | None = None,
            start_time: datetime | None = None,
            end_time: datetime | None = None,
            order: str | None = "desc",
            sort_by: str | None = "timestamp",
            limit: int = Query(default=100, ge=1, le=1000),
            offset: int = Query(default=0, ge=0)):
        filters = {
            Log.action: action,
            Log.username: username,
            Log.ip: ip,
            Log.severity: severity
        }
        stmt = select(Log)
        for column, value in filters.items():
            if value is not None:
                stmt = stmt.where(column.in_(value))
        if start_time is not None and end_time is not None:
            if start_time > end_time:
                raise HTTPException(
                status_code=422,
                detail="Invalid time request"
            )
        if start_time is not None:
            stmt = stmt.where(Log.timestamp >= start_time)
        if end_time is not None:
                    stmt = stmt.where(Log.timestamp <= end_time)
        if search is not None:
            pattern = f"%{search}%"
            condition = or_(
                Log.username.ilike(pattern),
                Log.action.ilike(pattern),
                Log.ip.ilike(pattern)
            )
            stmt = stmt.where(condition)
        count_stmt = select(func.count()).select_from(stmt.subquery())
        total = db.scalar(count_stmt)
        if sort_by in SORTABLE_COLUMNS and order in ("asc", "desc"):
            column = SORTABLE_COLUMNS[sort_by]
            if order == "asc":
                stmt = stmt.order_by(column.asc())
            else:
                stmt = stmt.order_by(column.desc())
        else:
            raise HTTPException(
                status_code=422,
                detail="Invalid sort column or order"
            )
        
        stmt = stmt.offset(offset)
        stmt = stmt.limit(limit)
        results = db.scalars(stmt).all()

        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "results" : results
        }

@app.get("/logs/{log_id}")
def get_log(log_id:int, db: Session = Depends(get_db)):
    log = db.get(Log, log_id)
    if log is None:
        raise HTTPException(
                status_code=404,
                detail="Log not found"
        )
    return log


@app.post("/logs")
def create_log(log: LogCreate , db: Session = Depends(get_db)): #LogCreate class makes the incoming json body accessible
    new_log = Log(
        username=log.username,
        timestamp=datetime.now(timezone.utc),
        action=log.action,
        ip=log.ip,
        severity=log.severity
    )
    new_log.severity = new_log.severity.upper()
    if new_log.severity not in valid_severity:
        raise HTTPException(
            status_code=400,
            detail="Invalid Severity"
        )
    db.add(new_log)
    db.commit()
    db.refresh(new_log)
    return new_log

@app.post("/rules")
def create_rule(rule: RuleCreate, db: Session = Depends(get_db)):
    new_rule = Rule(
        name=rule.name,
        description=rule.description,
        severity=rule.severity,
        action=rule.action,
        threshold=rule.threshold,
        window=rule.window
    )
    if new_rule.severity not in valid_severity:
        raise HTTPException(
            status_code=400,
            detail="Invalid Severity"
        )
    db.add(new_rule)
    db.commit()
    db.refresh(new_rule)
    return new_rule

@app.put("/logs/{log_id}")
def update_log(log_id: int, updated_log:LogCreate, db: Session = Depends(get_db)):
    log = db.get(Log, log_id)
    if log is not None:
        log.username = updated_log.username
        log.ip = updated_log.ip
        log.action = updated_log.action
        log.severity = updated_log.severity
        db.commit()
        db.refresh(log)
        return {"message": "Log updated"}
    raise HTTPException(
        status_code=404,
        detail="Log not found"
    )

@app.delete("/logs/{log_id}")
def delete_log(log_id: int, db: Session = Depends(get_db)):
    log = db.get(Log, log_id)
    if log is not None:
        db.delete(log)
        db.commit()
        return {"message": "Log deleted"}
    raise HTTPException(
        status_code=404,
        detail="Log not found"
    )

@app.post("/logs/upload")
async def upload_file(file: UploadFile, db: Session = Depends(get_db)):
    content = await file.read()
    decoded = content.decode("utf-8")
    lines = decoded.splitlines()
    amount = 0
    invalid_logs = []
    try:
        for line_number, line in enumerate(lines, start=1):
            parsed_log = parse_log_line(line)
            if parsed_log is None:
                invalid_logs.append({"line_number": line_number, "line": line})
                continue

            log = Log(
                timestamp=parsed_log["timestamp"],
                username=parsed_log["username"],
                action=parsed_log["action"],
                ip=parsed_log["ip"],
                severity=parsed_log["severity"]
            )
            amount += 1
            db.add(log)
        db.commit()
    except Exception as e:
        db.rollback()
        traceback.print_exc()
        raise HTTPException(
            status_code=500,
            detail="Failed to upload logs"
        )

    return {
        "filename": file.filename,
        "total_lines": len(lines),
        "valid_logs": amount,
        "invalid_logs": len(invalid_logs),
        "invalid_lines": invalid_logs,
    }

@app.get("/stats/logs-by-severity")
def logs_by_severity( db: Session = Depends(get_db)):
    results_dict = {}
    stmt = (
        select(Log.severity, func.count())
        .group_by(Log.severity)
    )
    results = db.execute(stmt)
    for key,value in results:
        results_dict[key] = value

    return results_dict

@app.get("/stats/top-ips")
def top_ips(limit: int = Query(default=10, ge=1, le=100), db: Session = Depends(get_db)):
    top_ips_lst = []
    stmt = (
        select(Log.ip, func.count())
        .group_by(Log.ip)
        .order_by(func.count().desc())
        .limit(limit)
        )
    results = db.execute(stmt)
    for k,v in results:
        top_ips_lst.append({"ip":k,"count":v})

    return top_ips_lst

@app.get("/stats/top-actions")
def top_actions(limit: int = Query(default=10, ge=1, le=100), db: Session = Depends(get_db)):
    top_actions_lst = []
    stmt = (
        select(Log.action, func.count())
        .group_by(Log.action)
        .order_by(func.count().desc())
        .limit(limit)
    )
    results = db.execute(stmt)
    for k,v in results:
        top_actions_lst.append({"action":k,"count":v})

    return top_actions_lst

#open/resolved
@app.get("/stats/alerts-by-status")
def alerts_by_status(db: Session = Depends(get_db)):
    results_dict = {
        "open":0,
        "resolved":0
    }
    stmt = (
        select(Alert.status, func.count())
        .group_by(Alert.status)
    )   
    results = db.execute(stmt)
    for k,v in results:
        results_dict[k] = v
    return results_dict