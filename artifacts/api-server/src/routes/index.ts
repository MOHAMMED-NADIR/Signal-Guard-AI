import { Router, type IRouter } from "express";
import healthRouter from "./health";
import signalguardRouter from "./signalguard";

const router: IRouter = Router();

router.use(healthRouter);
router.use(signalguardRouter);

export default router;
