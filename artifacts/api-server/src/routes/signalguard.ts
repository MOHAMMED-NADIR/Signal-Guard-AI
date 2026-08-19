import { Router, type IRouter } from "express";
import {
  AnalyzeSignalGuardMessageBody,
  GetSignalGuardCategoriesResponse,
  GetSignalGuardModelResponse,
  GetSignalGuardSamplesResponse,
  AnalyzeSignalGuardMessageResponse,
} from "@workspace/api-zod";
import { getSignalGuardModel } from "../lib/signalguard/model";

const router: IRouter = Router();

router.get("/signalguard/model", (_req, res) => {
  const data = GetSignalGuardModelResponse.parse(
    getSignalGuardModel().getInfo(),
  );
  res.json(data);
});

router.get("/signalguard/samples", (_req, res) => {
  const data = GetSignalGuardSamplesResponse.parse(
    getSignalGuardModel().getSamples(),
  );
  res.json(data);
});

router.get("/signalguard/categories", (_req, res) => {
  const data = GetSignalGuardCategoriesResponse.parse(
    getSignalGuardModel().getCategories(),
  );
  res.json(data);
});

router.post("/signalguard/analyze", (req, res) => {
  const parsed = AnalyzeSignalGuardMessageBody.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "Please enter at least 3 characters." });
    return;
  }

  const data = AnalyzeSignalGuardMessageResponse.parse(
    getSignalGuardModel().analyze(parsed.data.message),
  );
  res.json(data);
});

export default router;